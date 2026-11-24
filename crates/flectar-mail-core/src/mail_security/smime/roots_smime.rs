//! Dedicated S/MIME root certificate loader for Unix/Linux/OpenHarmony systems.
//!
//! Deliberately avoids TLS server-auth crates (`webpki-roots`,
//! `rustls-native-certs`, `rustls-webpki`), because TLS root bundles omit
//! dedicated S/MIME roots (`CKA_TRUST_EMAIL_PROTECTION`) and apply HTTPS
//! server-authentication rules.

use super::x509::ParsedCert;
#[cfg(smime_system_bundle)]
use super::x509::parse_certificates_from_bytes;
use std::collections::HashSet;
#[cfg(smime_system_bundle)]
use std::path::Path;
use std::sync::OnceLock;

/// Optional embedded Mozilla CCADB `CKA_TRUST_EMAIL_PROTECTION` root
/// certificates (DER). Populated for offline/minimal Linux & OpenHarmony
/// environments that ship no system CA bundle.
pub(crate) const BUNDLED_SMIME_ROOTS_DER: &[&[u8]] = &[];

/// Standard system CA bundle files checked on Linux/BSD/OpenHarmony, with
/// dedicated S/MIME bundles prioritized first.
#[cfg(smime_system_bundle)]
const SYSTEM_BUNDLE_FILES: &[&str] = &[
    // Fedora / RHEL / CentOS / Alma / Rocky dedicated email-protection trust bundle
    "/etc/pki/ca-trust/extracted/pem/email-ca-bundle.pem",
    // Debian / Ubuntu / Alpine / Arch / Flatpak freedesktop runtime
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-bundle.crt",
    // OpenHarmony system CA bundle
    "/etc/ssl/certs/cacert.pem",
];

#[cfg(smime_system_bundle)]
const SYSTEM_CERT_DIRS: &[&str] = &[
    "/system/etc/security/cacerts",
    "/etc/ssl/certs",
];

/// Load cached system + bundled S/MIME root CAs (parsed once per process).
#[cfg(smime_system_bundle)]
pub(crate) fn system_smime_roots() -> &'static [ParsedCert] {
    static ROOTS: OnceLock<Vec<ParsedCert>> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut roots = Vec::new();
        let mut seen = HashSet::new();

        for der in BUNDLED_SMIME_ROOTS_DER {
            if let Ok(cert) = ParsedCert::from_der(der)
                && seen.insert(cert.sha256_fpr.clone())
            {
                roots.push(cert);
            }
        }

        if let Ok(path) = std::env::var("SSL_CERT_FILE") {
            load_bundle_file(Path::new(&path), &mut seen, &mut roots);
        }
        if let Ok(dir) = std::env::var("SSL_CERT_DIR") {
            load_bundle_dir(Path::new(&dir), &mut seen, &mut roots);
        }

        let mut loaded_any_file = false;
        for path in SYSTEM_BUNDLE_FILES {
            let before = roots.len();
            load_bundle_file(Path::new(path), &mut seen, &mut roots);
            if roots.len() > before {
                loaded_any_file = true;
                // Stop once the highest-priority non-empty bundle (e.g. dedicated
                // email-ca-bundle.pem on Fedora/RHEL, or primary system bundle) loads.
                break;
            }
        }

        if !loaded_any_file {
            for dir in SYSTEM_CERT_DIRS {
                load_bundle_dir(Path::new(dir), &mut seen, &mut roots);
                if !roots.is_empty() {
                    break;
                }
            }
        }

        roots
    })
}

#[cfg(not(smime_system_bundle))]
#[allow(dead_code)]
pub(crate) fn system_smime_roots() -> &'static [ParsedCert] {
    static ROOTS: OnceLock<Vec<ParsedCert>> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut roots = Vec::new();
        let mut seen = HashSet::new();
        for der in BUNDLED_SMIME_ROOTS_DER {
            if let Ok(cert) = ParsedCert::from_der(der)
                && seen.insert(cert.sha256_fpr.clone())
            {
                roots.push(cert);
            }
        }
        roots
    })
}

#[cfg(smime_system_bundle)]
fn load_bundle_file(path: &Path, seen: &mut HashSet<String>, out: &mut Vec<ParsedCert>) {
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    if let Ok(certs) = parse_certificates_from_bytes(&bytes) {
        for cert in certs {
            if seen.insert(cert.sha256_fpr.clone()) {
                out.push(cert);
            }
        }
    }
}

#[cfg(smime_system_bundle)]
fn load_bundle_dir(dir: &Path, seen: &mut HashSet<String>, out: &mut Vec<ParsedCert>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(1024) {
        let path = entry.path();
        if path.is_file() {
            load_bundle_file(&path, seen, out);
        }
    }
}
