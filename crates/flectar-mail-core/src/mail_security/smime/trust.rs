//! Dedicated S/MIME X.509 certificate path and policy validation.
//!
//! Combines strict RFC 5280 / RFC 8550 leaf checks (`KeyUsage`, EKU
//! `id-kp-emailProtection`, SAN `rfc822Name` / `SmtpUTF8Mailbox`, `rfc822Name`
//! Name Constraints) with:
//! - Explicit local distrust & explicit user trust overrides from SQLite
//! - Pure-Rust cryptographic path verification (`x509.rs` + `aws-lc-rs`) for
//!   user-imported enterprise CAs and Linux/BSD/OpenHarmony system bundles
//! - Native OS S/MIME trust stores on Windows (CryptoAPI), Apple
//!   (Security.framework), and Android (`AndroidCAStore` PKIX via JNI hook).
//!
//! Completely decoupled from TLS server-auth crates (`rustls`, `webpki-roots`,
//! `rustls-webpki`, `rustls-native-certs`).

use super::x509::{ParsedCert, check_name_constraints};
use crate::mail_security::types::CertificateTrustState;
use std::collections::HashSet;
#[cfg(smime_android_trust)]
use std::sync::{Arc, OnceLock};

const MAX_CHAIN_DEPTH: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CertPurpose {
    Signing,
    Encryption,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChainTrustOutcome {
    /// Cryptographically valid, within validity window, trusted, and email matches.
    Trusted,
    /// Chain and signature are trusted and email matches, but the certificate or a CA is expired.
    Expired(String),
    /// Chain and signature are trusted and email matches, but the certificate is not yet valid.
    NotYetValid(String),
    /// Chain is trusted and valid, but the certificate's email(s) do not match `From:`.
    EmailMismatch {
        expected: String,
        cert_emails: Vec<String>,
    },
    /// Explicitly distrusted by the user locally.
    Distrusted,
    /// Fails policy (wrong KeyUsage, wrong EKU, CA used as leaf, Name Constraints violation).
    InvalidUsage(String),
    /// Could not chain to any trusted CA or user-trusted anchor.
    Untrusted(String),
}

impl ChainTrustOutcome {
    pub fn is_trusted_for_sending(&self) -> bool {
        matches!(self, Self::Trusted)
    }
}

/// Optional platform trust hook used on Android (`smime_android_trust`) so
/// managed-device enterprise CAs in `AndroidCAStore` are honored offline.
#[cfg(smime_android_trust)]
pub trait SmimePlatformTrust: Send + Sync + std::fmt::Debug {
    /// Verify `chain_der` (leaf followed by intermediates) against OS anchors
    /// plus `extra_anchors_der` at `epoch_seconds` with revocation disabled.
    /// Returns `Ok(())` if trusted, `Err("expired: ...")`, `Err("not-yet-valid: ...")`,
    /// or `Err("untrusted: ...")`.
    fn verify_smime_chain(
        &self,
        chain_der: &[&[u8]],
        extra_anchors_der: &[&[u8]],
        epoch_seconds: i64,
    ) -> std::result::Result<(), String>;
}

#[cfg(smime_android_trust)]
static SMIME_PLATFORM_TRUST: OnceLock<Arc<dyn SmimePlatformTrust>> = OnceLock::new();

/// Install the Android S/MIME trust bridge at startup.
#[cfg(smime_android_trust)]
pub fn use_smime_platform_trust(trust: Arc<dyn SmimePlatformTrust>) {
    let _ = SMIME_PLATFORM_TRUST.set(trust);
}

pub(crate) struct TrustContext<'a> {
    pub intermediates: &'a [ParsedCert],
    pub user_trusted_cas: &'a [ParsedCert],
    pub distrusted_fprs: &'a HashSet<String>,
    pub leaf_trust_state: CertificateTrustState,
    pub now_secs: i64,
    /// When `false` (used in isolated unit tests), skips reading the host OS
    /// trust store so tests are deterministic and hermetic.
    pub use_os_trust: bool,
}

/// Evaluate an S/MIME leaf certificate for `purpose` and optional `expected_email`.
pub(crate) fn verify_certificate(
    leaf: &ParsedCert,
    purpose: CertPurpose,
    expected_email: Option<&str>,
    ctx: &TrustContext<'_>,
) -> ChainTrustOutcome {
    // 1. Explicit local distrust ALWAYS overrides everything.
    if ctx.leaf_trust_state == CertificateTrustState::Distrusted
        || ctx.distrusted_fprs.contains(&leaf.sha256_fpr)
    {
        return ChainTrustOutcome::Distrusted;
    }

    // 2. Strict S/MIME leaf policy checks (never delegated solely to OS).
    if leaf.is_ca() {
        return ChainTrustOutcome::InvalidUsage(
            "Certificate is marked as a CA and cannot be used as an end-entity S/MIME certificate"
                .into(),
        );
    }
    if !leaf.eku_permits_email_protection() {
        return ChainTrustOutcome::InvalidUsage(
            "Certificate Extended Key Usage does not permit S/MIME email protection".into(),
        );
    }
    match purpose {
        CertPurpose::Signing if !leaf.can_sign() => {
            return ChainTrustOutcome::InvalidUsage(
                "Certificate Key Usage does not permit digital signatures".into(),
            );
        }
        CertPurpose::Encryption if !leaf.can_encrypt() => {
            return ChainTrustOutcome::InvalidUsage(
                "Certificate Key Usage does not permit encryption".into(),
            );
        }
        _ => {}
    }

    let cert_emails = leaf.effective_emails();
    let email_mismatch = expected_email.and_then(|expected| {
        let normalized = expected.trim().to_ascii_lowercase();
        if normalized.is_empty() || leaf.matches_email(&normalized) {
            None
        } else {
            Some(ChainTrustOutcome::EmailMismatch {
                expected: normalized,
                cert_emails: cert_emails.clone(),
            })
        }
    });

    // 3. Explicit user-pinned trust on the leaf certificate itself (e.g., user
    //    manually trusted a self-signed or peer cert). Still enforces validity
    //    window and email matching!
    if ctx.leaf_trust_state == CertificateTrustState::Trusted {
        return finalize_trusted_outcome(leaf, ctx.now_secs, email_mismatch);
    }

    // 4. Verify against user-imported trusted CAs first (pure-Rust verifier).
    let mut best_time_issue: Option<ChainTrustOutcome> = None;
    let mut nc_failure: Option<String> = None;
    let mut last_untrusted: Option<String> = None;

    if !ctx.user_trusted_cas.is_empty() {
        match verify_chain_against_anchors(
            leaf,
            ctx.intermediates,
            ctx.user_trusted_cas,
            ctx.distrusted_fprs,
            expected_email,
            ctx.now_secs,
        ) {
            ChainSearch::Trusted => {
                return finalize_trusted_outcome(leaf, ctx.now_secs, email_mismatch);
            }
            ChainSearch::Expired(msg) => {
                best_time_issue = Some(ChainTrustOutcome::Expired(msg));
            }
            ChainSearch::NotYetValid(msg) => {
                best_time_issue.get_or_insert(ChainTrustOutcome::NotYetValid(msg));
            }
            ChainSearch::Distrusted => return ChainTrustOutcome::Distrusted,
            ChainSearch::NameConstraintViolation(msg) => {
                nc_failure = Some(msg);
            }
            ChainSearch::Untrusted(msg) => {
                last_untrusted = Some(msg);
            }
        }
    }

    // 5. Verify against OS native S/MIME trust store (or system bundle on Unix).
    if ctx.use_os_trust {
        match verify_with_os_trust(leaf, expected_email, ctx) {
            ChainSearch::Trusted => {
                return finalize_trusted_outcome(leaf, ctx.now_secs, email_mismatch);
            }
            ChainSearch::Expired(msg) => {
                best_time_issue = Some(ChainTrustOutcome::Expired(msg));
            }
            ChainSearch::NotYetValid(msg) => {
                best_time_issue.get_or_insert(ChainTrustOutcome::NotYetValid(msg));
            }
            ChainSearch::Distrusted => return ChainTrustOutcome::Distrusted,
            ChainSearch::NameConstraintViolation(msg) => {
                nc_failure.get_or_insert(msg);
            }
            ChainSearch::Untrusted(msg) => {
                last_untrusted.get_or_insert(msg);
            }
        }
    }

    if let Some(msg) = nc_failure {
        return ChainTrustOutcome::InvalidUsage(msg);
    }
    if let Some(time_issue) = best_time_issue {
        return time_issue;
    }

    if let Some(mismatch) = email_mismatch {
        // Still untrusted, report untrusted unless caller wants mismatch details;
        // reporting untrusted is safer because an attacker could forge any cert.
        let _ = mismatch;
    }

    if ctx.now_secs > leaf.not_after {
        return ChainTrustOutcome::Untrusted(
            "Certificate is expired and its issuer is not trusted".into(),
        );
    }
    if ctx.now_secs < leaf.not_before {
        return ChainTrustOutcome::Untrusted(
            "Certificate is not yet valid and its issuer is not trusted".into(),
        );
    }

    ChainTrustOutcome::Untrusted(last_untrusted.unwrap_or_else(|| {
        "Certificate issuer is not in your trusted S/MIME Certificate Authorities".into()
    }))
}

fn finalize_trusted_outcome(
    leaf: &ParsedCert,
    now_secs: i64,
    email_mismatch: Option<ChainTrustOutcome>,
) -> ChainTrustOutcome {
    if now_secs > leaf.not_after {
        return ChainTrustOutcome::Expired("Certificate has expired".into());
    }
    if now_secs < leaf.not_before {
        return ChainTrustOutcome::NotYetValid("Certificate is not yet valid".into());
    }
    if let Some(mismatch) = email_mismatch {
        return mismatch;
    }
    ChainTrustOutcome::Trusted
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ChainSearch {
    Trusted,
    Expired(String),
    NotYetValid(String),
    Distrusted,
    NameConstraintViolation(String),
    Untrusted(String),
}

/// Pure-Rust X.509 certification path verification against `anchors`.
/// Enforces:
/// - Cryptographic signatures along the chain via `aws-lc-rs`
/// - `BasicConstraints` (`cA = true` and `pathLenConstraint`)
/// - CA `keyCertSign` (when KeyUsage present)
/// - Intermediate EKU (absent EKU allowed; if present must allow `id-kp-emailProtection` or `anyExtendedKeyUsage`)
/// - `rfc822Name` Name Constraints along every CA in the chain
/// - Local distrust list overrides
fn verify_chain_against_anchors(
    leaf: &ParsedCert,
    intermediates: &[ParsedCert],
    anchors: &[ParsedCert],
    distrusted_fprs: &HashSet<String>,
    expected_email: Option<&str>,
    now_secs: i64,
) -> ChainSearch {
    let mut visited = HashSet::new();
    visited.insert(leaf.sha256_fpr.clone());
    let mut ca_stack: Vec<&ParsedCert> = Vec::new();
    search_chain(
        leaf,
        intermediates,
        anchors,
        distrusted_fprs,
        leaf,
        expected_email,
        now_secs,
        &mut visited,
        &mut ca_stack,
    )
}

#[allow(clippy::too_many_arguments)]
fn search_chain<'a>(
    current: &'a ParsedCert,
    intermediates: &'a [ParsedCert],
    anchors: &'a [ParsedCert],
    distrusted_fprs: &HashSet<String>,
    leaf: &'a ParsedCert,
    expected_email: Option<&str>,
    now_secs: i64,
    visited: &mut HashSet<String>,
    ca_stack: &mut Vec<&'a ParsedCert>,
) -> ChainSearch {
    if ca_stack.len() >= MAX_CHAIN_DEPTH {
        return ChainSearch::Untrusted("Certificate chain exceeds maximum depth".into());
    }

    let mut fallback: Option<ChainSearch> = None;

    // 1. Check direct issuance by any trusted anchor.
    for anchor in anchors {
        if current.issuer_der != anchor.subject_der {
            continue;
        }
        if current.verify_issued_by(anchor).is_err() {
            continue;
        }
        if distrusted_fprs.contains(&anchor.sha256_fpr) {
            return ChainSearch::Distrusted;
        }
        if !ca_constraints_ok(anchor, ca_stack.len(), true) {
            continue;
        }
        ca_stack.push(anchor);
        let outcome = evaluate_completed_chain(leaf, ca_stack, expected_email, now_secs);
        ca_stack.pop();
        match outcome {
            ChainSearch::Trusted => return ChainSearch::Trusted,
            other => {
                if fallback.is_none() {
                    fallback = Some(other);
                }
            }
        }
    }

    // 2. Recurse through intermediate CAs.
    for inter in intermediates {
        if visited.contains(&inter.sha256_fpr) {
            continue;
        }
        if current.issuer_der != inter.subject_der {
            continue;
        }
        if !ca_constraints_ok(inter, ca_stack.len(), false) {
            continue;
        }
        if current.verify_issued_by(inter).is_err() {
            continue;
        }
        if distrusted_fprs.contains(&inter.sha256_fpr) {
            return ChainSearch::Distrusted;
        }
        visited.insert(inter.sha256_fpr.clone());
        ca_stack.push(inter);
        let res = search_chain(
            inter,
            intermediates,
            anchors,
            distrusted_fprs,
            leaf,
            expected_email,
            now_secs,
            visited,
            ca_stack,
        );
        ca_stack.pop();
        visited.remove(&inter.sha256_fpr);
        match res {
            ChainSearch::Trusted => return ChainSearch::Trusted,
            ChainSearch::Distrusted => return ChainSearch::Distrusted,
            other => {
                if fallback.is_none() {
                    fallback = Some(other);
                }
            }
        }
    }

    fallback.unwrap_or_else(|| {
        ChainSearch::Untrusted("No trusted certification path found".into())
    })
}

fn ca_constraints_ok(ca: &ParsedCert, non_self_issued_below: usize, is_trust_anchor: bool) -> bool {
    // Intermediate CAs MUST have BasicConstraints with cA = true.
    // Trust anchors may omit BasicConstraints (legacy v1 roots), but if present must have cA = true.
    match ca.basic_constraints {
        Some(bc) => {
            if !bc.is_ca {
                return false;
            }
            if let Some(max_len) = bc.path_len
                && (non_self_issued_below as u64) > max_len
            {
                return false;
            }
        }
        None if !is_trust_anchor => return false,
        None => {}
    }
    if let Some(ku) = ca.key_usage
        && !ku.key_cert_sign
    {
        return false;
    }
    // Intermediate CAs omitting EKU are valid per RFC 5280; if present it must
    // allow id-kp-emailProtection or anyExtendedKeyUsage.
    if !is_trust_anchor && !ca.eku_permits_email_protection() {
        return false;
    }
    true
}

fn evaluate_completed_chain(
    leaf: &ParsedCert,
    ca_stack: &[&ParsedCert],
    expected_email: Option<&str>,
    now_secs: i64,
) -> ChainSearch {
    // Name constraints check across all CAs in the chain for every leaf email + expected_email.
    for email in leaf.effective_emails() {
        if let Err(err) = check_name_constraints(ca_stack, &email) {
            return ChainSearch::NameConstraintViolation(err.to_string());
        }
    }
    if let Some(expected) = expected_email {
        let normalized = expected.trim().to_ascii_lowercase();
        if !normalized.is_empty()
            && leaf.matches_email(&normalized)
            && let Err(err) = check_name_constraints(ca_stack, &normalized)
        {
            return ChainSearch::NameConstraintViolation(err.to_string());
        }
    }

    // Time validity checks along leaf + CAs.
    if now_secs > leaf.not_after {
        return ChainSearch::Expired("Signer certificate has expired".into());
    }
    if now_secs < leaf.not_before {
        return ChainSearch::NotYetValid("Signer certificate is not yet valid".into());
    }
    for ca in ca_stack {
        if now_secs > ca.not_after {
            return ChainSearch::Expired(format!(
                "Issuer certificate ({}) has expired",
                if ca.subject_cn.is_empty() {
                    &ca.subject_dn
                } else {
                    &ca.subject_cn
                }
            ));
        }
        if now_secs < ca.not_before {
            return ChainSearch::NotYetValid("Issuer certificate is not yet valid".into());
        }
    }
    ChainSearch::Trusted
}

// ---------------------------------------------------------------------------
// Platform-specific OS S/MIME Trust Backends
// ---------------------------------------------------------------------------

/// Inspect CA certificates in an OS-constructed chain (or candidate intermediate
/// chain) for local explicit distrust, intermediate EKU violations, and
/// `rfc822Name` Name Constraints.
#[cfg_attr(
    not(any(smime_cryptoapi, smime_security_framework, smime_android_trust, test)),
    allow(dead_code)
)]
pub(crate) fn inspect_os_chain_cas(
    leaf: &ParsedCert,
    parsed_cas: &[ParsedCert],
    expected_email: Option<&str>,
    ctx: &TrustContext<'_>,
) -> Option<ChainSearch> {
    for ca in parsed_cas {
        if ctx.distrusted_fprs.contains(&ca.sha256_fpr) {
            return Some(ChainSearch::Distrusted);
        }
        if !ca.is_self_issued() && !ca.eku_permits_email_protection() {
            return Some(ChainSearch::Untrusted(
                "Intermediate CA Extended Key Usage does not permit S/MIME email protection".into(),
            ));
        }
    }
    let ca_refs: Vec<&ParsedCert> = parsed_cas.iter().collect();
    for email in leaf.effective_emails() {
        if let Err(e) = check_name_constraints(&ca_refs, &email) {
            return Some(ChainSearch::NameConstraintViolation(e.to_string()));
        }
    }
    if let Some(expected) = expected_email {
        let norm = expected.trim().to_ascii_lowercase();
        if !norm.is_empty()
            && leaf.matches_email(&norm)
            && let Err(e) = check_name_constraints(&ca_refs, &norm)
        {
            return Some(ChainSearch::NameConstraintViolation(e.to_string()));
        }
    }
    None
}

/// Walk `intermediates` upward from `leaf` to collect the ordered chain of
/// intermediate CAs that cryptographically issue `leaf`.
#[cfg_attr(
    not(any(smime_security_framework, smime_android_trust, test)),
    allow(dead_code)
)]
pub(crate) fn collect_ordered_intermediates(
    leaf: &ParsedCert,
    intermediates: &[ParsedCert],
) -> Vec<ParsedCert> {
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    seen.insert(leaf.sha256_fpr.clone());
    let mut current = leaf;
    for _ in 0..MAX_CHAIN_DEPTH {
        if current.is_self_issued() {
            break;
        }
        let Some(issuer) = intermediates.iter().find(|cand| {
            !cand.is_self_issued()
                && !seen.contains(&cand.sha256_fpr)
                && current.issuer_der == cand.subject_der
                && current.verify_issued_by(cand).is_ok()
        }) else {
            break;
        };
        seen.insert(issuer.sha256_fpr.clone());
        chain.push(issuer.clone());
        current = chain.last().unwrap();
    }
    chain
}

#[cfg(smime_cryptoapi)]
fn verify_with_os_trust(
    leaf: &ParsedCert,
    expected_email: Option<&str>,
    ctx: &TrustContext<'_>,
) -> ChainSearch {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::Security::Cryptography::{
        CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, CERT_CHAIN_CONTEXT, CERT_CHAIN_PARA,
        CERT_STORE_ADD_USE_EXISTING, CERT_STORE_PROV_MEMORY, CERT_TRUST_IS_NOT_TIME_VALID,
        CERT_USAGE_MATCH, CTL_USAGE, CertAddEncodedCertificateToStore, CertCloseStore,
        CertCreateCertificateContext, CertFreeCertificateChain, CertFreeCertificateContext,
        CertGetCertificateChain, CertOpenStore, HCERTCHAINENGINE, PKCS_7_ASN_ENCODING,
        USAGE_MATCH_TYPE_AND, X509_ASN_ENCODING, szOID_PKIX_KP_EMAIL_PROTECTION,
    };

    const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

    unsafe {
        let leaf_ctx = CertCreateCertificateContext(
            ENCODING,
            leaf.der.as_ptr(),
            u32::try_from(leaf.der.len()).unwrap_or(0),
        );
        if leaf_ctx.is_null() {
            return ChainSearch::Untrusted("CryptoAPI could not parse leaf certificate".into());
        }

        let extra_store = CertOpenStore(
            CERT_STORE_PROV_MEMORY,
            0,
            0,
            0,
            std::ptr::null(),
        );
        if !extra_store.is_null() {
            for inter in ctx.intermediates {
                let _ = CertAddEncodedCertificateToStore(
                    extra_store,
                    ENCODING,
                    inter.der.as_ptr(),
                    u32::try_from(inter.der.len()).unwrap_or(0),
                    CERT_STORE_ADD_USE_EXISTING,
                    std::ptr::null_mut(),
                );
            }
        }

        let mut eku_oid = szOID_PKIX_KP_EMAIL_PROTECTION as *mut u8;
        let para = CERT_CHAIN_PARA {
            cbSize: u32::try_from(std::mem::size_of::<CERT_CHAIN_PARA>()).unwrap(),
            RequestedUsage: CERT_USAGE_MATCH {
                dwType: USAGE_MATCH_TYPE_AND,
                Usage: CTL_USAGE {
                    cUsageIdentifier: 1,
                    rgpszUsageIdentifier: &mut eku_oid,
                },
            },
            ..std::mem::zeroed()
        };

        // Convert Unix epoch seconds to Windows FILETIME (100ns ticks since 1601-01-01).
        const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
        let ticks = (ctx.now_secs.saturating_add(EPOCH_DIFF_SECS)).max(0) as u64 * 10_000_000;
        let filetime = FILETIME {
            dwLowDateTime: ticks as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };

        let mut chain_ctx: *mut CERT_CHAIN_CONTEXT = std::ptr::null_mut();
        let ok = CertGetCertificateChain(
            std::ptr::null_mut() as HCERTCHAINENGINE,
            leaf_ctx,
            &filetime,
            extra_store,
            &para,
            CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
            std::ptr::null(),
            &mut chain_ctx,
        );

        let result = if ok == 0 || chain_ctx.is_null() {
            ChainSearch::Untrusted("Windows CryptoAPI could not build certificate chain".into())
        } else {
            let err_status = (*chain_ctx).TrustStatus.dwErrorStatus;
            // Inspect built chain elements for local distrust & NameConstraints.
            let mut parsed_cas = Vec::new();
            if (*chain_ctx).cChain > 0 && !(*chain_ctx).rgpChain.is_null() {
                let simple = *(*chain_ctx).rgpChain;
                if !simple.is_null() && (*simple).cElement > 1 && !(*simple).rgpElement.is_null() {
                    let elements = std::slice::from_raw_parts(
                        (*simple).rgpElement,
                        (*simple).cElement as usize,
                    );
                    for &elem in &elements[1..] {
                        if !elem.is_null() && !(*elem).pCertContext.is_null() {
                            let cc = (*elem).pCertContext;
                            let der = std::slice::from_raw_parts(
                                (*cc).pbCertEncoded,
                                (*cc).cbCertEncoded as usize,
                            );
                            if let Ok(parsed) = ParsedCert::from_der(der) {
                                parsed_cas.push(parsed);
                            }
                        }
                    }
                }
            }

            if let Some(violation) = inspect_os_chain_cas(leaf, &parsed_cas, expected_email, ctx) {
                violation
            } else if err_status == 0 {
                ChainSearch::Trusted
            } else if (err_status & !CERT_TRUST_IS_NOT_TIME_VALID) == 0 {
                if ctx.now_secs > leaf.not_after {
                    ChainSearch::Expired("Certificate has expired".into())
                } else if ctx.now_secs < leaf.not_before {
                    ChainSearch::NotYetValid("Certificate is not yet valid".into())
                } else {
                    ChainSearch::Expired("A certificate in the chain is outside its validity window".into())
                }
            } else {
                ChainSearch::Untrusted(format!(
                    "Windows CryptoAPI rejected chain (status 0x{err_status:08x})"
                ))
            }
        };

        if !chain_ctx.is_null() {
            CertFreeCertificateChain(chain_ctx);
        }
        if !extra_store.is_null() {
            CertCloseStore(extra_store, 0);
        }
        CertFreeCertificateContext(leaf_ctx);
        result
    }
}

#[cfg(smime_security_framework)]
fn verify_with_os_trust(
    leaf: &ParsedCert,
    expected_email: Option<&str>,
    ctx: &TrustContext<'_>,
) -> ChainSearch {
    use std::ffi::c_void;

    type CFTypeRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFDateRef = *const c_void;
    type CFErrorRef = *const c_void;
    type SecCertificateRef = *const c_void;
    type SecPolicyRef = *const c_void;
    type SecTrustRef = *const c_void;
    type CFIndex = isize;
    type OSStatus = i32;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeArrayCallBacks: c_void;
        fn CFDataCreate(allocator: CFTypeRef, bytes: *const u8, length: CFIndex) -> CFDataRef;
        fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
        fn CFDataGetLength(the_data: CFDataRef) -> CFIndex;
        fn CFArrayCreate(
            allocator: CFTypeRef,
            values: *const CFTypeRef,
            num_values: CFIndex,
            callbacks: *const c_void,
        ) -> CFArrayRef;
        fn CFArrayGetCount(the_array: CFArrayRef) -> CFIndex;
        fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: CFIndex) -> *const c_void;
        fn CFDateCreate(allocator: CFTypeRef, at: f64) -> CFDateRef;
        fn CFRelease(cf: CFTypeRef);
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecCertificateCreateWithData(allocator: CFTypeRef, data: CFDataRef) -> SecCertificateRef;
        fn SecCertificateCopyData(certificate: SecCertificateRef) -> CFDataRef;
        fn SecPolicyCreateBasicX509() -> SecPolicyRef;
        fn SecTrustCreateWithCertificates(
            certificates: CFTypeRef,
            policies: CFTypeRef,
            trust: *mut SecTrustRef,
        ) -> OSStatus;
        fn SecTrustSetNetworkFetchAllowed(trust: SecTrustRef, allow_fetch: u8) -> OSStatus;
        fn SecTrustSetVerifyDate(trust: SecTrustRef, verify_date: CFDateRef) -> OSStatus;
        fn SecTrustEvaluateWithError(trust: SecTrustRef, error: *mut CFErrorRef) -> u8;
        fn SecTrustCopyCertificateChain(trust: SecTrustRef) -> CFArrayRef;
    }

    // CoreFoundation absolute time epoch is 2001-01-01T00:00:00Z.
    const CF_EPOCH_OFFSET: f64 = 978_307_200.0;

    unsafe {
        let mut sec_certs: Vec<CFTypeRef> = Vec::with_capacity(1 + ctx.intermediates.len());
        let make_cert = |der: &[u8]| -> Option<SecCertificateRef> {
            let data = CFDataCreate(std::ptr::null(), der.as_ptr(), der.len() as CFIndex);
            if data.is_null() {
                return None;
            }
            let cert = SecCertificateCreateWithData(std::ptr::null(), data);
            CFRelease(data);
            (!cert.is_null()).then_some(cert)
        };

        let Some(leaf_ref) = make_cert(&leaf.der) else {
            return ChainSearch::Untrusted("Security.framework could not parse leaf certificate".into());
        };
        sec_certs.push(leaf_ref);
        for inter in ctx.intermediates {
            if let Some(c) = make_cert(&inter.der) {
                sec_certs.push(c);
            }
        }

        let cert_array = CFArrayCreate(
            std::ptr::null(),
            sec_certs.as_ptr(),
            sec_certs.len() as CFIndex,
            &raw const kCFTypeArrayCallBacks,
        );
        for c in sec_certs {
            CFRelease(c);
        }
        if cert_array.is_null() {
            return ChainSearch::Untrusted("Failed to build Security.framework certificate array".into());
        }

        let policy = SecPolicyCreateBasicX509();
        let mut trust: SecTrustRef = std::ptr::null();
        let status = SecTrustCreateWithCertificates(cert_array, policy, &mut trust);
        CFRelease(cert_array);
        if !policy.is_null() {
            CFRelease(policy);
        }
        if status != 0 || trust.is_null() {
            return ChainSearch::Untrusted(format!(
                "Security.framework SecTrustCreateWithCertificates failed ({status})"
            ));
        }

        let _ = SecTrustSetNetworkFetchAllowed(trust, 0);
        let eval_at = |secs: i64| -> bool {
            let verify_date = CFDateCreate(std::ptr::null(), (secs as f64) - CF_EPOCH_OFFSET);
            if !verify_date.is_null() {
                let _ = SecTrustSetVerifyDate(trust, verify_date);
                CFRelease(verify_date);
            }
            let mut error: CFErrorRef = std::ptr::null();
            let ok = SecTrustEvaluateWithError(trust, &mut error);
            if !error.is_null() {
                CFRelease(error);
            }
            ok != 0
        };

        let ok_now = eval_at(ctx.now_secs);
        // If evaluation at `now_secs` failed and the leaf is outside its validity window,
        // probe inside the leaf's validity window to distinguish a trusted-but-expired
        // chain from an untrusted chain.
        let trusted_within_window = if ok_now {
            true
        } else if ctx.now_secs > leaf.not_after || ctx.now_secs < leaf.not_before {
            let probe_secs = leaf.not_before.saturating_add(1).min(leaf.not_after);
            eval_at(probe_secs)
        } else {
            false
        };

        // Extract built CA chain from SecTrustCopyCertificateChain for local distrust,
        // intermediate EKU, and rfc822Name Name Constraints checks.
        let mut parsed_cas = Vec::new();
        if trusted_within_window {
            let chain_arr = SecTrustCopyCertificateChain(trust);
            if !chain_arr.is_null() {
                let count = CFArrayGetCount(chain_arr);
                for idx in 1..count {
                    let cert_ref = CFArrayGetValueAtIndex(chain_arr, idx);
                    if !cert_ref.is_null() {
                        let data_ref = SecCertificateCopyData(cert_ref);
                        if !data_ref.is_null() {
                            let ptr = CFDataGetBytePtr(data_ref);
                            let len = CFDataGetLength(data_ref);
                            if !ptr.is_null() && len > 0 {
                                let der = std::slice::from_raw_parts(ptr, len as usize);
                                if let Ok(parsed) = ParsedCert::from_der(der) {
                                    parsed_cas.push(parsed);
                                }
                            }
                            CFRelease(data_ref);
                        }
                    }
                }
                CFRelease(chain_arr);
            }
            if parsed_cas.is_empty() {
                parsed_cas = collect_ordered_intermediates(leaf, ctx.intermediates);
            }
        }
        CFRelease(trust);

        if !trusted_within_window {
            return ChainSearch::Untrusted(
                "Apple Security.framework did not trust certificate chain".into(),
            );
        }
        if let Some(violation) = inspect_os_chain_cas(leaf, &parsed_cas, expected_email, ctx) {
            return violation;
        }
        if ok_now {
            ChainSearch::Trusted
        } else if ctx.now_secs > leaf.not_after {
            ChainSearch::Expired("Certificate has expired".into())
        } else if ctx.now_secs < leaf.not_before {
            ChainSearch::NotYetValid("Certificate is not yet valid".into())
        } else {
            ChainSearch::Expired("A certificate in the chain is outside its validity window".into())
        }
    }
}

#[cfg(smime_android_trust)]
fn verify_with_os_trust(
    leaf: &ParsedCert,
    expected_email: Option<&str>,
    ctx: &TrustContext<'_>,
) -> ChainSearch {
    let ordered_cas = collect_ordered_intermediates(leaf, ctx.intermediates);
    if let Some(violation) = inspect_os_chain_cas(leaf, &ordered_cas, expected_email, ctx) {
        return violation;
    }
    let Some(platform) = SMIME_PLATFORM_TRUST.get() else {
        return ChainSearch::Untrusted("Android S/MIME trust bridge is not initialized".into());
    };
    let mut chain: Vec<&[u8]> = Vec::with_capacity(1 + ctx.intermediates.len());
    chain.push(leaf.der.as_slice());
    for inter in &ordered_cas {
        chain.push(inter.der.as_slice());
    }
    for inter in ctx.intermediates {
        if !ordered_cas.iter().any(|c| c.sha256_fpr == inter.sha256_fpr) {
            chain.push(inter.der.as_slice());
        }
    }
    let extra: Vec<&[u8]> = ctx.user_trusted_cas.iter().map(|c| c.der.as_slice()).collect();
    match platform.verify_smime_chain(&chain, &extra, ctx.now_secs) {
        Ok(()) => ChainSearch::Trusted,
        Err(reason) if reason.starts_with("expired:") => ChainSearch::Expired(reason),
        Err(reason) if reason.starts_with("not-yet-valid:") => ChainSearch::NotYetValid(reason),
        Err(reason) => ChainSearch::Untrusted(reason),
    }
}

#[cfg(smime_system_bundle)]
fn verify_with_os_trust(
    leaf: &ParsedCert,
    expected_email: Option<&str>,
    ctx: &TrustContext<'_>,
) -> ChainSearch {
    let roots = super::roots_smime::system_smime_roots();
    if roots.is_empty() {
        return ChainSearch::Untrusted("No system S/MIME CA bundle available".into());
    }
    verify_chain_against_anchors(
        leaf,
        ctx.intermediates,
        roots,
        ctx.distrusted_fprs,
        expected_email,
        ctx.now_secs,
    )
}
