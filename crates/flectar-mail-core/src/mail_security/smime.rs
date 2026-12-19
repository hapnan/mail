//! S/MIME via the installed GnuPG `gpgsm` engine. Private keys, smart-card
//! PINs, and PKCS#12 passphrases stay with gpg-agent/gpgsm; account settings
//! store only public certificate fingerprints and per-identity preferences.

use super::{MAX_CRYPTO_BYTES, MAX_STATUS_BYTES, crlf, decode_colon, multipart, split_entity};
use crate::{
    error::{CoreError, Result},
    models::{Address, AttachmentMeta},
};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf, process::Stdio, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_CERT_IMPORT_BYTES: usize = 2 * 1024 * 1024;
const MAX_IDENTITIES: usize = 1000;
const MAX_RECIPIENT_CERTS: usize = 500;

/// Which end-to-end message protection protocol applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecurityProtocol {
    OpenPgp,
    Smime,
}

impl SecurityProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenPgp => "openpgp",
            Self::Smime => "smime",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::OpenPgp => "OpenPGP",
            Self::Smime => "S/MIME",
        }
    }
}

/// Resolved outgoing protection policy for a single sender identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveSecurity {
    pub protocol: SecurityProtocol,
    pub sign: bool,
    pub encrypt: bool,
}

/// Outcome of verifying a digital signature and its signing key/certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureValidity {
    Valid,
    AddressMismatch,
    Untrusted,
    Expired,
    Revoked,
    WeakHash,
    Unchecked,
}

impl SignatureValidity {
    pub fn state_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Untrusted | Self::AddressMismatch | Self::Unchecked => "untrusted",
            Self::Expired | Self::Revoked | Self::WeakHash => "invalid",
        }
    }
}

/// Summary of the signer displayed in the unified security indicator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerSummary {
    pub display: String,
    pub issuer: Option<String>,
    pub fingerprint: String,
    pub validity: SignatureValidity,
}

/// Protection detected from stored message metadata without invoking GnuPG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedProtection {
    None,
    OpenPgpSigned,
    OpenPgpEncrypted,
    SmimeSigned,
    SmimeEncrypted,
}

/// Result of inspecting a message's security state without decrypting it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageSecurityInspection {
    pub protocol: SecurityProtocol,
    pub encrypted: bool,
    pub signer: Option<SignerSummary>,
    pub certificate_collected: bool,
    pub summary: String,
    pub detail: String,
}

impl MessageSecurityInspection {
    pub fn state(&self) -> &'static str {
        if self.encrypted && self.signer.is_none() {
            return "encrypted";
        }
        match &self.signer {
            Some(signer) => signer.validity.state_str(),
            None => "untrusted",
        }
    }
}

/// Per-sender-identity S/MIME preferences.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SmimeIdentitySecurity {
    pub certificate_fingerprint: String,
    pub encryption_certificate_fingerprint: String,
    pub sign_by_default: bool,
    pub require_encryption: bool,
}

impl SmimeIdentitySecurity {
    pub fn enabled(&self) -> bool {
        self.sign_by_default || self.require_encryption
    }

    pub fn is_empty(&self) -> bool {
        !self.enabled()
            && self.certificate_fingerprint.trim().is_empty()
            && self.encryption_certificate_fingerprint.trim().is_empty()
    }

    pub fn signing_fingerprint(&self) -> &str {
        &self.certificate_fingerprint
    }

    pub fn encryption_fingerprint(&self) -> &str {
        if self.encryption_certificate_fingerprint.is_empty() {
            &self.certificate_fingerprint
        } else {
            &self.encryption_certificate_fingerprint
        }
    }

    pub fn validate(&mut self) -> Result<()> {
        self.certificate_fingerprint =
            cert_fingerprint(&self.certificate_fingerprint, !self.enabled())?;
        self.encryption_certificate_fingerprint =
            cert_fingerprint(&self.encryption_certificate_fingerprint, true)?;
        Ok(())
    }
}

/// Account-level S/MIME configuration kept alongside OpenPGP settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SmimeSecurity {
    /// Lowercase sender email -> S/MIME defaults for that sender identity.
    pub identities: BTreeMap<String, SmimeIdentitySecurity>,
    /// Lowercase recipient email -> collected or pinned certificate fingerprint.
    pub recipient_certificates: BTreeMap<String, String>,
}

impl SmimeSecurity {
    pub fn identity(&self, sender: &str) -> Option<&SmimeIdentitySecurity> {
        self.identities.get(&sender.trim().to_lowercase())
    }

    pub fn enabled_for(&self, sender: &str) -> bool {
        self.identity(sender)
            .is_some_and(SmimeIdentitySecurity::enabled)
    }

    pub fn any_enabled(&self) -> bool {
        self.identities.values().any(SmimeIdentitySecurity::enabled)
    }

    pub fn validate(&mut self) -> Result<()> {
        if self.identities.len() > MAX_IDENTITIES {
            return Err(smime_error("Too many S/MIME sender identities"));
        }
        let mut identities = BTreeMap::new();
        for (email, mut entry) in std::mem::take(&mut self.identities) {
            let email = email.trim().to_lowercase();
            if email.parse::<lettre::Address>().is_err() {
                return Err(smime_error("Invalid sender email address"));
            }
            entry.validate()?;
            if entry.is_empty() {
                continue;
            }
            if identities.insert(email, entry).is_some() {
                return Err(smime_error("Duplicate S/MIME sender identity"));
            }
        }
        self.identities = identities;

        if self.recipient_certificates.len() > MAX_RECIPIENT_CERTS {
            return Err(smime_error("Too many recipient certificates"));
        }
        let mut certs = BTreeMap::new();
        for (email, fpr) in &self.recipient_certificates {
            let email = email.trim().to_lowercase();
            if email.parse::<lettre::Address>().is_err() {
                return Err(smime_error("Invalid recipient email address"));
            }
            if certs.insert(email, cert_fingerprint(fpr, false)?).is_some() {
                return Err(smime_error("Duplicate recipient certificate address"));
            }
        }
        self.recipient_certificates = certs;
        Ok(())
    }

    /// Record a collected recipient certificate if under the configured cap.
    /// Returns `true` when the mapping was newly inserted or updated.
    pub fn record_recipient_cert(&mut self, email: &str, fpr: &str) -> Result<bool> {
        let email = email.trim().to_lowercase();
        if email.parse::<lettre::Address>().is_err() {
            return Err(smime_error("Invalid recipient email address"));
        }
        let fpr = cert_fingerprint(fpr, false)?;
        if self.recipient_certificates.get(&email).map(String::as_str) == Some(fpr.as_str()) {
            return Ok(false);
        }
        if !self.recipient_certificates.contains_key(&email)
            && self.recipient_certificates.len() >= MAX_RECIPIENT_CERTS
        {
            return Ok(false);
        }
        self.recipient_certificates.insert(email, fpr);
        Ok(true)
    }
}

/// Parsed metadata for an X.509 certificate in `gpgsm`'s keybox.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertificateInfo {
    pub fingerprint: String,
    pub has_secret: bool,
    pub subject_dn: String,
    pub common_name: Option<String>,
    pub organization: Option<String>,
    pub issuer_dn: String,
    pub issuer_name: Option<String>,
    pub emails: Vec<String>,
    pub valid: bool,
    pub expired: bool,
    pub revoked: bool,
    pub can_sign: bool,
    pub can_encrypt: bool,
    pub created_at: Option<i64>,
    pub expires_at: Option<i64>,
}

impl CertificateInfo {
    pub fn claims_email(&self, email: &str) -> bool {
        let email = email.trim();
        !email.is_empty() && self.emails.iter().any(|e| e.eq_ignore_ascii_case(email))
    }

    pub fn display_name(&self) -> String {
        let email = self.emails.first().map(String::as_str);
        match (self.common_name.as_deref(), email) {
            (Some(cn), Some(addr)) if !cn.eq_ignore_ascii_case(addr) => format!("{cn} <{addr}>"),
            (Some(cn), _) => cn.to_owned(),
            (None, Some(addr)) => addr.to_owned(),
            (None, None) if !self.subject_dn.is_empty() => self.subject_dn.clone(),
            (None, None) => self.fingerprint.clone(),
        }
    }
}

/// Result of importing a certificate or PKCS#12 bundle into `gpgsm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedCertificate {
    pub fingerprint: String,
    pub has_secret: bool,
    pub info: Option<CertificateInfo>,
}

/// Internal result of opening an S/MIME message, including any certificate
/// eligible to be collected for future encryption to the sender.
pub(crate) struct SmimeOpened {
    pub(crate) text: String,
    pub(crate) status: String,
    pub(crate) mime: Vec<u8>,
    pub(crate) encrypted: bool,
    pub(crate) signer: Option<SignerSummary>,
    pub(crate) collectible_cert: Option<(String, String)>,
}

pub(crate) fn smime_error(message: &str) -> CoreError {
    CoreError::Other(format!("S/MIME: {message}"))
}

/// Normalize an X.509 certificate fingerprint (40- or 64-digit hex), stripping
/// ASCII whitespace and colons. Rejects leading `-` so values can never act as
/// CLI options.
pub fn cert_fingerprint(value: &str, allow_empty: bool) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.starts_with('-') {
        return Err(smime_error(
            "Use the full 40- or 64-digit certificate fingerprint",
        ));
    }
    let normalized: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != ':')
        .collect();
    if (allow_empty && normalized.is_empty())
        || (matches!(normalized.len(), 40 | 64)
            && normalized.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        Ok(normalized.to_ascii_uppercase())
    } else {
        Err(smime_error(
            "Use the full 40- or 64-digit certificate fingerprint",
        ))
    }
}

struct GpgsmOutput {
    stdout: Vec<u8>,
    status: String,
    success: bool,
}

#[derive(Clone, Default)]
pub struct Gpgsm {
    // Tests use an isolated keybox; production uses the user's GnuPG home.
    pub(crate) home: Option<PathBuf>,
}

impl Gpgsm {
    async fn run_raw(&self, args: &[String], input: Option<&[u8]>) -> Result<GpgsmOutput> {
        if cfg!(mobile) {
            return Err(smime_error("S/MIME requires desktop GnuPG (gpgsm)"));
        }
        if input.is_some_and(|data| data.len() > MAX_CRYPTO_BYTES) {
            return Err(smime_error("Message exceeds the 100 MiB S/MIME limit"));
        }
        let status_file = tempfile::NamedTempFile::new()?;
        let mut cmd = tokio::process::Command::new("gpgsm");
        cmd.args(["--no-options", "--batch", "--yes", "--status-file"]);
        cmd.arg(status_file.path());
        if let Some(home) = &self.home {
            cmd.arg("--homedir").arg(home);
        }
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|_| {
            smime_error("Install GnuPG 2.x (gpgsm) and make gpgsm available on PATH")
        })?;
        let mut stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let task = async {
            let write = async {
                if let Some(input) = input {
                    stdin.write_all(input).await?;
                }
                drop(stdin);
                Ok::<_, std::io::Error>(())
            };
            let read = async {
                let mut data = Vec::new();
                stdout
                    .take((MAX_CRYPTO_BYTES + 1) as u64)
                    .read_to_end(&mut data)
                    .await?;
                Ok::<_, std::io::Error>(data)
            };
            let err = async {
                let mut data = Vec::new();
                stderr.take(1024 * 1024).read_to_end(&mut data).await?;
                Ok::<_, std::io::Error>(data)
            };
            let (_, data, _diagnostics) = tokio::try_join!(write, read, err)?;
            if data.len() > MAX_CRYPTO_BYTES {
                return Err(smime_error("S/MIME output exceeds the size limit"));
            }
            let exit = child.wait().await?;
            let mut status_bytes = Vec::new();
            tokio::fs::File::open(status_file.path())
                .await?
                .take((MAX_STATUS_BYTES + 1) as u64)
                .read_to_end(&mut status_bytes)
                .await?;
            if status_bytes.len() > MAX_STATUS_BYTES {
                return Err(smime_error("gpgsm status exceeds the size limit"));
            }
            let status = String::from_utf8_lossy(&status_bytes).into_owned();
            Ok(GpgsmOutput {
                stdout: data,
                status,
                success: exit.success(),
            })
        };
        tokio::time::timeout(Duration::from_secs(120), task)
            .await
            .map_err(|_| smime_error("gpgsm timed out; no message was sent"))?
    }

    async fn run(&self, args: &[String], input: Option<&[u8]>) -> Result<(Vec<u8>, String)> {
        let output = self.run_raw(args, input).await?;
        if !output.success {
            return Err(map_status_error(&output.status));
        }
        Ok((output.stdout, output.status))
    }

    /// Import a certificate (`.cer`, `.crt`, `.pem`, `.der`, `.p7c`) or a
    /// personal PKCS#12 bundle (`.p12`, `.pfx`). When `interactive_pinentry`
    /// is true, `gpg-agent`'s pinentry prompts for the PKCS#12 passphrase so
    /// no secret ever enters this process.
    pub async fn import_certificate(
        &self,
        data: &[u8],
        interactive_pinentry: bool,
    ) -> Result<Vec<ImportedCertificate>> {
        if data.len() > MAX_CERT_IMPORT_BYTES {
            return Err(smime_error("Certificate files must be smaller than 2 MiB"));
        }
        let temp = tempfile::NamedTempFile::new()?;
        tokio::fs::write(temp.path(), data).await?;
        let mut args = Vec::new();
        if interactive_pinentry {
            args.extend(["--pinentry-mode".to_owned(), "ask".to_owned()]);
        }
        args.extend([
            "--import".to_owned(),
            temp.path().to_string_lossy().into_owned(),
        ]);
        let output = self.run_raw(&args, None).await?;
        if !output.success {
            return Err(map_status_error(&output.status));
        }
        let imported = parse_import_ok(&output.status);
        if imported.is_empty() && !import_res_has_entries(&output.status) {
            return Err(smime_error(
                "No certificate or private key was found in the selected file",
            ));
        }
        let mut results = Vec::with_capacity(imported.len());
        for (fpr, reason) in imported {
            let has_secret = (reason & 16) != 0;
            let info = self.cert_info(&fpr, has_secret, false).await.ok().flatten();
            let has_secret = has_secret || info.as_ref().is_some_and(|c| c.has_secret);
            results.push(ImportedCertificate {
                fingerprint: fpr,
                has_secret,
                info,
            });
        }
        Ok(results)
    }

    pub async fn export_public_certificate(&self, fpr: &str) -> Result<Vec<u8>> {
        let fpr = cert_fingerprint(fpr, false)?;
        let (data, _) = self
            .run(&["--armor".into(), "--export".into(), fpr], None)
            .await?;
        if data.is_empty() {
            return Err(smime_error("Certificate not found"));
        }
        Ok(data)
    }

    pub async fn list_certificates(
        &self,
        secret: bool,
        validate: bool,
    ) -> Result<Vec<CertificateInfo>> {
        let mut args = vec!["--with-colons".to_owned()];
        if validate {
            args.push("--with-validation".to_owned());
        }
        args.push(if secret {
            "--list-secret-keys".to_owned()
        } else {
            "--list-keys".to_owned()
        });
        let output = self.run_raw(&args, None).await?;
        if !output.success {
            // An empty keybox can cause gpgsm to exit non-zero when listing.
            if output.stdout.is_empty()
                && (output.status.is_empty() || output.status.contains("No secret key"))
            {
                return Ok(Vec::new());
            }
            return Err(map_status_error(&output.status));
        }
        let listing = String::from_utf8_lossy(&output.stdout);
        Ok(parse_cert_listing(&listing, chrono::Utc::now().timestamp()))
    }

    pub async fn cert_info(
        &self,
        fpr: &str,
        secret: bool,
        validate: bool,
    ) -> Result<Option<CertificateInfo>> {
        let fpr = cert_fingerprint(fpr, false)?;
        let mut args = vec!["--with-colons".to_owned()];
        if validate {
            args.push("--with-validation".to_owned());
        }
        args.push(if secret {
            "--list-secret-keys".to_owned()
        } else {
            "--list-keys".to_owned()
        });
        args.push(fpr.clone());
        let output = self.run_raw(&args, None).await?;
        if !output.success && output.stdout.is_empty() {
            return Ok(None);
        }
        let listing = String::from_utf8_lossy(&output.stdout);
        Ok(parse_cert_listing(&listing, chrono::Utc::now().timestamp())
            .into_iter()
            .find(|cert| cert.fingerprint == fpr))
    }

    pub async fn check_cert(
        &self,
        fpr: &str,
        email: &str,
        secret: bool,
        capability: char,
    ) -> Result<CertificateInfo> {
        let fpr = cert_fingerprint(fpr, false)?;
        let cert = self.cert_info(&fpr, secret, true).await?.ok_or_else(|| {
            smime_error(if secret {
                "The personal S/MIME certificate and private key were not found in gpgsm"
            } else {
                "The S/MIME certificate was not found in gpgsm"
            })
        })?;
        if cert.revoked {
            return Err(smime_error("The S/MIME certificate has been revoked"));
        }
        if cert.expired {
            return Err(smime_error("The S/MIME certificate has expired"));
        }
        if !cert.valid {
            return Err(smime_error(
                "The S/MIME certificate is not valid or its issuer CA is not trusted in gpgsm",
            ));
        }
        if !cert.claims_email(email) {
            return Err(smime_error(&format!(
                "The S/MIME certificate does not match {email}"
            )));
        }
        let capable = match capability {
            'S' => cert.can_sign,
            'E' => cert.can_encrypt,
            _ => false,
        };
        if !capable {
            return Err(smime_error(if capability == 'S' {
                "The S/MIME certificate cannot be used for signing"
            } else {
                "The S/MIME certificate cannot be used for encryption"
            }));
        }
        Ok(cert)
    }

    pub async fn resolve_recipient_cert(
        &self,
        email: &str,
        pinned: &BTreeMap<String, String>,
    ) -> Result<String> {
        let key = email.trim().to_lowercase();
        if let Some(fpr) = pinned.get(&key) {
            let cert = self.check_cert(fpr, email, false, 'E').await?;
            return Ok(cert.fingerprint);
        }
        let certs = self.list_certificates(false, true).await?;
        certs
            .into_iter()
            .filter(|cert| {
                cert.valid
                    && !cert.expired
                    && !cert.revoked
                    && cert.can_encrypt
                    && cert.claims_email(email)
            })
            .max_by_key(|cert| (cert.expires_at.unwrap_or(0), cert.created_at.unwrap_or(0)))
            .map(|cert| cert.fingerprint)
            .ok_or_else(|| {
                smime_error(&format!(
                    "No valid S/MIME certificate found for {email}. Encryption is required"
                ))
            })
    }

    pub async fn preflight_identity(
        &self,
        identity: &SmimeIdentitySecurity,
        sender: &str,
        pinned_recipients: &BTreeMap<String, String>,
        recipients: &[Address],
    ) -> Result<()> {
        let mut checked = identity.clone();
        checked.validate()?;
        if !checked.enabled() {
            return Ok(());
        }
        if checked.sign_by_default {
            self.check_cert(checked.signing_fingerprint(), sender, true, 'S')
                .await?;
        }
        if checked.require_encryption {
            self.check_cert(checked.encryption_fingerprint(), sender, true, 'E')
                .await?;
            for recipient in recipients {
                if recipient.email.eq_ignore_ascii_case(sender) {
                    continue;
                }
                self.resolve_recipient_cert(&recipient.email, pinned_recipients)
                    .await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn protect(
        &self,
        raw: &[u8],
        policy: &super::MailSecurity,
        sender: &str,
        recipients: &[Address],
    ) -> Result<Vec<u8>> {
        let identity = policy
            .smime
            .identity(sender)
            .filter(|id| id.enabled())
            .ok_or_else(|| smime_error("No S/MIME configuration is active for this sender"))?;
        let mut identity = identity.clone();
        identity.validate()?;
        self.preflight_identity(
            &identity,
            sender,
            &policy.smime.recipient_certificates,
            recipients,
        )
        .await?;
        let (headers, mut entity) = split_entity(raw)?;
        if identity.sign_by_default {
            entity = crate::mime::seven_bit_for_signing(&entity)
                .ok_or_else(|| smime_error("Malformed MIME message"))?;
            let (der, status) = self
                .run(
                    &[
                        "--digest-algo".into(),
                        "SHA256".into(),
                        "--include-certs".into(),
                        "-2".into(),
                        "--local-user".into(),
                        identity.signing_fingerprint().to_owned(),
                        "--sign".into(),
                        "--detach-sign".into(),
                    ],
                    Some(&entity),
                )
                .await?;
            if !status.contains("[GNUPG:] SIG_CREATED ") || der.is_empty() {
                return Err(smime_error("gpgsm did not confirm the S/MIME signature"));
            }
            let b64 = crate::mime::base64_lines(&der);
            let sig_part = format!(
                "Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n\
                 Content-Transfer-Encoding: base64\r\n\
                 Content-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\n{b64}"
            );
            entity = multipart(
                "signed",
                "application/pkcs7-signature",
                Some("sha-256"),
                &entity,
                sig_part.as_bytes(),
            );
        }
        if identity.require_encryption {
            let mut recipient_fprs = vec![identity.encryption_fingerprint().to_owned()];
            for recipient in recipients {
                if recipient.email.eq_ignore_ascii_case(sender) {
                    continue;
                }
                let fpr = self
                    .resolve_recipient_cert(&recipient.email, &policy.smime.recipient_certificates)
                    .await?;
                if !recipient_fprs.iter().any(|existing| existing == &fpr) {
                    recipient_fprs.push(fpr);
                }
            }
            let mut args = vec!["--cipher-algo".to_owned(), "AES256".to_owned()];
            for fpr in recipient_fprs {
                args.push("--recipient".to_owned());
                args.push(fpr);
            }
            args.push("--encrypt".to_owned());
            let (der, status) = self.run(&args, Some(&entity)).await?;
            if !status.contains("[GNUPG:] END_ENCRYPTION") || der.is_empty() {
                return Err(smime_error("gpgsm did not confirm S/MIME encryption"));
            }
            let b64 = crate::mime::base64_lines(&der);
            entity = format!(
                "Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"\r\n\
                 Content-Transfer-Encoding: base64\r\n\
                 Content-Disposition: attachment; filename=\"smime.p7m\"\r\n\r\n{b64}"
            )
            .into_bytes();
        }
        Ok([headers, entity].concat())
    }

    /// Verify and (unless `verify_only`) decrypt an S/MIME message. Returns
    /// signer identity, certificate validity, and any encryption certificate
    /// that can be collected for the sender.
    pub(crate) async fn open_message(
        &self,
        raw: &[u8],
        sender_email: Option<&str>,
        verify_only: bool,
    ) -> Result<SmimeOpened> {
        use mail_parser::MimeHeaders;
        if raw.len() > MAX_CRYPTO_BYTES {
            return Err(smime_error("Message exceeds the 100 MiB S/MIME limit"));
        }
        let mut entity = raw.to_vec();
        let mut encrypted = false;
        let mut signer: Option<SignerSummary> = None;
        let mut collectible_cert: Option<(String, String)> = None;
        let mut extra_note: Option<String> = None;

        for _ in 0..8 {
            let parsed = mail_parser::MessageParser::default()
                .parse(entity.as_slice())
                .ok_or_else(|| smime_error("Malformed S/MIME MIME message"))?;
            let root = parsed
                .parts
                .first()
                .ok_or_else(|| smime_error("Missing MIME part"))?;
            let ctype = root.content_type();
            let main_type = ctype
                .map(mail_parser::ContentType::ctype)
                .unwrap_or_default();
            let subtype = ctype
                .and_then(mail_parser::ContentType::subtype)
                .unwrap_or_default();
            let protocol = ctype
                .and_then(|ct| ct.attribute("protocol"))
                .unwrap_or_default();
            let smime_type = ctype
                .and_then(|ct| ct.attribute("smime-type"))
                .unwrap_or_default();

            if main_type.eq_ignore_ascii_case("multipart")
                && subtype.eq_ignore_ascii_case("signed")
                && is_pkcs7_signature_type(protocol)
            {
                let parts = root
                    .sub_parts()
                    .filter(|p| p.len() == 2)
                    .ok_or_else(|| smime_error("Signed S/MIME message must have two parts"))?;
                let signed = &parsed.parts[parts[0] as usize];
                let data = crlf(&entity[signed.offset_header as usize..signed.offset_end as usize]);
                let sig_bytes = parsed.parts[parts[1] as usize].contents();
                let sig_file = tempfile::NamedTempFile::new()?;
                tokio::fs::write(sig_file.path(), sig_bytes).await?;
                let mut args = Vec::new();
                if !is_pem_armored(sig_bytes) {
                    args.push("--assume-binary".to_owned());
                }
                args.extend([
                    "--verify".to_owned(),
                    sig_file.path().to_string_lossy().into_owned(),
                    "-".to_owned(),
                ]);
                let output = self.run_raw(&args, Some(&data)).await?;
                let outcome = self.finish_verification(&output, sender_email).await?;
                signer = outcome.signer;
                if outcome.collectible_cert.is_some() {
                    collectible_cert = outcome.collectible_cert;
                }
                extra_note = outcome.note;
                entity = data;
                continue;
            }

            if is_pkcs7_mime_type(main_type, subtype) {
                let bytes = root.contents();
                let kind = cms_content_type(bytes).or_else(|| {
                    if smime_type.eq_ignore_ascii_case("signed-data") {
                        Some(CmsContentKind::Signed)
                    } else if smime_type.eq_ignore_ascii_case("enveloped-data")
                        || smime_type.eq_ignore_ascii_case("authenveloped-data")
                    {
                        Some(CmsContentKind::Enveloped)
                    } else {
                        None
                    }
                });
                match kind {
                    Some(CmsContentKind::Signed) => {
                        let in_file = tempfile::NamedTempFile::new()?;
                        let out_file = tempfile::NamedTempFile::new()?;
                        tokio::fs::write(in_file.path(), bytes).await?;
                        let mut args = Vec::new();
                        if !is_pem_armored(bytes) {
                            args.push("--assume-binary".to_owned());
                        }
                        args.extend([
                            "--verify".to_owned(),
                            "--output".to_owned(),
                            out_file.path().to_string_lossy().into_owned(),
                            in_file.path().to_string_lossy().into_owned(),
                        ]);
                        let output = self.run_raw(&args, None).await?;
                        // Always reject a tampered signature before reading output.
                        let outcome = self.finish_verification(&output, sender_email).await?;
                        let mut extracted = Vec::new();
                        tokio::fs::File::open(out_file.path())
                            .await?
                            .take((MAX_CRYPTO_BYTES + 1) as u64)
                            .read_to_end(&mut extracted)
                            .await?;
                        if extracted.len() > MAX_CRYPTO_BYTES {
                            return Err(smime_error(
                                "Verified S/MIME content exceeds the size limit",
                            ));
                        }
                        if extracted.is_empty() {
                            return Err(smime_error(
                                "gpgsm did not extract content from the signed S/MIME message",
                            ));
                        }
                        signer = outcome.signer;
                        if outcome.collectible_cert.is_some() {
                            collectible_cert = outcome.collectible_cert;
                        }
                        extra_note = outcome.note;
                        entity = extracted;
                        continue;
                    }
                    Some(CmsContentKind::Enveloped | CmsContentKind::AuthEnveloped) | None => {
                        if verify_only {
                            return Ok(SmimeOpened {
                                text: String::new(),
                                status: "Encrypted with S/MIME. Click Decrypt to open it."
                                    .to_owned(),
                                mime: Vec::new(),
                                encrypted: true,
                                signer: None,
                                collectible_cert: None,
                            });
                        }
                        let mut args = Vec::new();
                        if !is_pem_armored(bytes) {
                            args.push("--assume-binary".to_owned());
                        }
                        args.push("--decrypt".to_owned());
                        let output = self.run_raw(&args, Some(bytes)).await?;
                        if !output.success || !smime_decryption_okay(&output.status) {
                            return Err(map_status_error(&output.status));
                        }
                        encrypted = true;
                        entity = output.stdout;
                        continue;
                    }
                }
            }

            break;
        }

        if !encrypted && signer.is_none() {
            return Err(smime_error("No supported S/MIME content found"));
        }

        let parsed = mail_parser::MessageParser::default()
            .parse(entity.as_slice())
            .ok_or_else(|| smime_error("Decrypted S/MIME MIME could not be parsed"))?;
        let text = crate::mime::first_body_text(&parsed).unwrap_or_default();
        let attachment_count = parsed.attachments().count();
        let protection = if encrypted {
            "Decrypted with S/MIME."
        } else {
            "Not encrypted."
        };
        let sig_sentence = match &signer {
            Some(summary) => format_signer_status(summary, extra_note.as_deref()),
            None => "No digital signature; sender identity is unverified.".to_owned(),
        };
        Ok(SmimeOpened {
            text,
            status: format!(
                "{protection} {sig_sentence} {attachment_count} attachment(s); export the decrypted message to open them. Outer subject and addresses are not authenticated by this signature."
            ),
            mime: entity,
            encrypted,
            signer,
            collectible_cert,
        })
    }

    async fn finish_verification(
        &self,
        output: &GpgsmOutput,
        sender_email: Option<&str>,
    ) -> Result<VerifyOutcome> {
        let initial = parse_smime_verify_status(&output.status, None, sender_email)?;
        if !output.success && !initial.has_sig_status {
            return Err(map_status_error(&output.status));
        }
        let cert = match initial.fingerprint.as_deref() {
            Some(fpr) if cert_fingerprint(fpr, false).is_ok() => {
                self.cert_info(fpr, false, true).await.ok().flatten()
            }
            _ => None,
        };
        let parsed = parse_smime_verify_status(&output.status, cert.as_ref(), sender_email)?;
        let Some(signer) = parsed.signer else {
            return Err(smime_error("The S/MIME signature could not be verified"));
        };
        let collectible_cert = if signer.validity == SignatureValidity::Valid {
            if let Some(sender) = sender_email.map(str::trim).filter(|s| !s.is_empty()) {
                self.find_collectible_cert(sender, cert.as_ref(), &signer.fingerprint)
                    .await
            } else {
                None
            }
        } else {
            None
        };
        Ok(VerifyOutcome {
            signer: Some(signer),
            collectible_cert,
            note: parsed.note,
        })
    }

    /// Find a valid, unexpired, unrevoked, encryption-capable certificate for
    /// `sender`: prefer the signing certificate itself when dual-purpose, or
    /// fall back to a matching encryption certificate imported alongside it
    /// from CMS `SignedData` (enterprise dual-cert PKI).
    async fn find_collectible_cert(
        &self,
        sender: &str,
        signing_cert: Option<&CertificateInfo>,
        signing_fpr: &str,
    ) -> Option<(String, String)> {
        if let Some(cert) = signing_cert
            && cert.valid
            && !cert.expired
            && !cert.revoked
            && cert.can_encrypt
            && cert.claims_email(sender)
        {
            return Some((sender.to_lowercase(), signing_fpr.to_owned()));
        }
        let certs = self.list_certificates(false, true).await.ok()?;
        certs
            .into_iter()
            .filter(|cert| {
                cert.valid
                    && !cert.expired
                    && !cert.revoked
                    && cert.can_encrypt
                    && cert.claims_email(sender)
            })
            .max_by_key(|cert| (cert.expires_at.unwrap_or(0), cert.created_at.unwrap_or(0)))
            .map(|cert| (sender.to_lowercase(), cert.fingerprint))
    }
}

struct VerifyOutcome {
    signer: Option<SignerSummary>,
    collectible_cert: Option<(String, String)>,
    note: Option<String>,
}

pub(crate) struct ParsedVerify {
    pub(crate) has_sig_status: bool,
    pub(crate) fingerprint: Option<String>,
    pub(crate) signer: Option<SignerSummary>,
    pub(crate) note: Option<String>,
}

pub(crate) fn format_signer_status(signer: &SignerSummary, note: Option<&str>) -> String {
    let issuer = signer
        .issuer
        .as_deref()
        .map(|name| format!(" (issued by {name})"))
        .unwrap_or_default();
    let verdict = match signer.validity {
        SignatureValidity::Valid => "certificate valid and trusted",
        SignatureValidity::AddressMismatch => "certificate does not match the sender address",
        SignatureValidity::Untrusted => "certificate issuer is not trusted in gpgsm",
        SignatureValidity::Expired => "certificate or signature has expired",
        SignatureValidity::Revoked => "certificate has been revoked",
        SignatureValidity::WeakHash => "signature uses a weak hash algorithm",
        SignatureValidity::Unchecked => "certificate could not be checked",
    };
    match note {
        Some(extra) => format!(
            "Signed by {}{issuer} [{}]: {verdict}. {extra}",
            signer.display, signer.fingerprint
        ),
        None => format!(
            "Signed by {}{issuer} [{}]: {verdict}.",
            signer.display, signer.fingerprint
        ),
    }
}

fn map_status_error(status: &str) -> CoreError {
    // Do not expose raw gpgsm diagnostics (paths, DNs, user data).
    smime_error(if status.contains("NO_SECKEY") {
        "The private key is unavailable in gpgsm"
    } else if status.contains("NO_PUBKEY") {
        "The signer's or recipient's certificate is unavailable in gpgsm"
    } else if status.contains("BAD_PASSPHRASE") || status.contains("MISSING_PASSPHRASE") {
        "Unlock the private key or enter the PKCS#12 passphrase using GnuPG's pinentry"
    } else if status.contains("BADSIG") {
        "The S/MIME digital signature is invalid; the message may have been tampered with"
    } else {
        "gpgsm could not complete the operation. Check certificate validity, trust, and pinentry"
    })
}

pub(crate) fn parse_import_ok(status: &str) -> Vec<(String, u32)> {
    status
        .lines()
        .filter_map(|line| line.strip_prefix("[GNUPG:] IMPORT_OK "))
        .filter_map(|rest| {
            let mut parts = rest.split_whitespace();
            let reason = parts.next()?.parse::<u32>().ok()?;
            let fpr = cert_fingerprint(parts.next()?, false).ok()?;
            Some((fpr, reason))
        })
        .collect()
}

fn import_res_has_entries(status: &str) -> bool {
    status
        .lines()
        .filter_map(|line| line.strip_prefix("[GNUPG:] IMPORT_RES "))
        .any(|rest| rest.split_whitespace().next().is_some_and(|n| n != "0"))
}

pub(crate) fn smime_decryption_okay(status: &str) -> bool {
    let has = |tag: &str| status.lines().any(|line| line == format!("[GNUPG:] {tag}"));
    has("BEGIN_DECRYPTION")
        && has("DECRYPTION_OKAY")
        && has("END_DECRYPTION")
        && !has("DECRYPTION_FAILED")
}

fn weak_smime_hash(id: &str) -> Option<&'static str> {
    match id {
        "1" | "1.2.840.113549.2.5" => Some("MD5"),
        "2" | "1.3.14.3.2.26" => Some("SHA-1"),
        "3" | "1.3.36.3.2.1" => Some("RIPEMD-160"),
        _ => None,
    }
}

pub(crate) fn parse_smime_verify_status(
    status: &str,
    cert: Option<&CertificateInfo>,
    sender_email: Option<&str>,
) -> Result<ParsedVerify> {
    let has_tag = |name: &str| {
        status.lines().any(|line| {
            line.strip_prefix("[GNUPG:] ")
                .and_then(|rest| rest.split_whitespace().next())
                == Some(name)
        })
    };
    if has_tag("BADSIG") {
        return Err(smime_error(
            "The S/MIME digital signature is invalid; the message may have been tampered with",
        ));
    }

    let mut fpr: Option<String> = None;
    let mut good_uid: Option<String> = None;
    let mut weak_hash: Option<&'static str> = None;
    let mut has_valid_sig = false;
    let mut has_revoked_sig = has_tag("REVKEYSIG");
    let mut has_expired_sig = has_tag("EXPKEYSIG") || has_tag("EXPSIG");
    let mut missing_cert = has_tag("NO_PUBKEY");
    let mut has_err_sig = false;
    let mut trust_full = false;
    let mut trust_untrusted = false;

    for line in status.lines() {
        let Some(rest) = line.strip_prefix("[GNUPG:] ") else {
            continue;
        };
        let mut parts = rest.splitn(2, ' ');
        let Some(tag) = parts.next() else { continue };
        let tail = parts.next().unwrap_or_default();
        let fields: Vec<&str> = tail.split_whitespace().collect();
        match tag {
            "VALIDSIG" => {
                has_valid_sig = true;
                if fpr.is_none() {
                    fpr = fields
                        .get(9)
                        .or_else(|| fields.first())
                        .and_then(|s| cert_fingerprint(s, false).ok());
                }
                if let Some(hash) = fields.get(7).and_then(|h| weak_smime_hash(h)) {
                    weak_hash = Some(hash);
                }
            }
            "GOODSIG" => {
                if fpr.is_none() {
                    fpr = fields.first().and_then(|s| cert_fingerprint(s, false).ok());
                }
                if let Some((_, uid)) = tail.split_once(' ')
                    && !uid.trim().is_empty()
                {
                    good_uid = Some(uid.trim().to_owned());
                }
            }
            "EXPKEYSIG" | "EXPSIG" => {
                has_expired_sig = true;
                if fpr.is_none() {
                    fpr = fields.first().and_then(|s| cert_fingerprint(s, false).ok());
                }
            }
            "REVKEYSIG" => {
                has_revoked_sig = true;
                if fpr.is_none() {
                    fpr = fields.first().and_then(|s| cert_fingerprint(s, false).ok());
                }
            }
            "ERRSIG" => {
                has_err_sig = true;
                if fpr.is_none() {
                    fpr = fields
                        .get(6)
                        .or_else(|| fields.first())
                        .and_then(|s| cert_fingerprint(s, false).ok())
                        .or_else(|| fields.first().map(|s| s.to_ascii_uppercase()));
                }
                if let Some(hash) = fields.get(2).and_then(|h| weak_smime_hash(h)) {
                    weak_hash = Some(hash);
                }
                if fields.get(5) == Some(&"9") {
                    missing_cert = true;
                }
            }
            "TRUST_FULLY" | "TRUST_ULTIMATE" => trust_full = true,
            "TRUST_UNDEFINED" | "TRUST_NEVER" | "TRUST_MARGINAL" => trust_untrusted = true,
            _ => {}
        }
    }

    let has_sig_status =
        has_valid_sig || good_uid.is_some() || has_revoked_sig || has_expired_sig || has_err_sig;
    if !has_sig_status {
        return Ok(ParsedVerify {
            has_sig_status: false,
            fingerprint: None,
            signer: None,
            note: None,
        });
    }

    let fingerprint = fpr.unwrap_or_else(|| "UNKNOWN".to_owned());
    let (validity, note) = if let Some(hash) = weak_hash {
        (
            SignatureValidity::WeakHash,
            Some(format!("Uses weak hash algorithm {hash}.")),
        )
    } else if has_revoked_sig || cert.is_some_and(|c| c.revoked) {
        (SignatureValidity::Revoked, None)
    } else if has_expired_sig || cert.is_some_and(|c| c.expired) {
        (SignatureValidity::Expired, None)
    } else if has_valid_sig {
        let trusted = if trust_full {
            true
        } else if trust_untrusted {
            false
        } else {
            cert.is_some_and(|c| c.valid && !c.expired && !c.revoked)
        };
        if !trusted {
            (SignatureValidity::Untrusted, None)
        } else if let Some(sender) = sender_email.map(str::trim).filter(|s| !s.is_empty()) {
            match cert {
                Some(info) if info.claims_email(sender) => (SignatureValidity::Valid, None),
                Some(_) => (SignatureValidity::AddressMismatch, None),
                None => (SignatureValidity::Unchecked, None),
            }
        } else {
            (SignatureValidity::Valid, None)
        }
    } else if missing_cert {
        (
            SignatureValidity::Unchecked,
            Some("Signer certificate is not available in gpgsm.".to_owned()),
        )
    } else {
        (SignatureValidity::Unchecked, None)
    };

    let display = cert
        .map(CertificateInfo::display_name)
        .or(good_uid)
        .unwrap_or_else(|| fingerprint.clone());
    let issuer = cert.and_then(|c| c.issuer_name.clone());

    Ok(ParsedVerify {
        has_sig_status: true,
        fingerprint: Some(fingerprint.clone()),
        signer: Some(SignerSummary {
            display,
            issuer,
            fingerprint,
            validity,
        }),
        note,
    })
}

/// Parse `gpgsm --with-colons` output into structured certificate metadata.
pub fn parse_cert_listing(listing: &str, now_ts: i64) -> Vec<CertificateInfo> {
    let mut certs = Vec::new();
    let mut current: Option<CertificateInfo> = None;

    for line in listing.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 10 {
            continue;
        }
        match fields[0] {
            "crt" | "crs" => {
                if let Some(cert) = current.take() {
                    certs.push(cert);
                }
                let has_secret = fields[0] == "crs";
                let validity = fields[1];
                let mut valid = matches!(validity, "f" | "u");
                let mut expired = validity == "e";
                let revoked = validity == "r";
                let created_at = parse_gpgsm_timestamp(fields[5]);
                let expires_at = parse_gpgsm_timestamp(fields[6]);
                if let Some(ts) = expires_at
                    && ts > 0
                    && ts <= now_ts
                {
                    expired = true;
                    valid = false;
                }
                let issuer_raw = decode_colon(fields[9]);
                let (issuer_dn, issuer_name) =
                    if !issuer_raw.trim().is_empty() && !issuer_raw.contains(['\r', '\n', '\0']) {
                        let attrs = parse_dn(&issuer_raw);
                        let name = dn_attr(&attrs, "CN")
                            .or_else(|| dn_attr(&attrs, "O"))
                            .map(str::to_owned);
                        (issuer_raw, name)
                    } else {
                        (String::new(), None)
                    };
                let caps = fields.get(11).copied().unwrap_or_default();
                let disabled = caps.contains('D');
                let can_sign = !disabled && (caps.contains('s') || caps.contains('S'));
                let can_encrypt = !disabled && (caps.contains('e') || caps.contains('E'));
                current = Some(CertificateInfo {
                    fingerprint: String::new(),
                    has_secret,
                    subject_dn: String::new(),
                    common_name: None,
                    organization: None,
                    issuer_dn,
                    issuer_name,
                    emails: Vec::new(),
                    valid,
                    expired,
                    revoked,
                    can_sign,
                    can_encrypt,
                    created_at,
                    expires_at,
                });
            }
            "fpr" => {
                if let Some(cert) = current.as_mut()
                    && cert.fingerprint.is_empty()
                    && let Ok(fpr) = cert_fingerprint(fields[9], false)
                {
                    cert.fingerprint = fpr;
                }
            }
            "uid" if !matches!(fields[1], "r" | "e" | "i") => {
                let Some(cert) = current.as_mut() else {
                    continue;
                };
                let value = decode_colon(fields[9]);
                if value.is_empty() || value.contains(['\r', '\n', '\0']) {
                    continue;
                }
                if value.contains('=') {
                    let attrs = parse_dn(&value);
                    if cert.subject_dn.is_empty() {
                        cert.subject_dn = value.clone();
                        cert.common_name = dn_attr(&attrs, "CN").map(str::to_owned);
                        cert.organization = dn_attr(&attrs, "O").map(str::to_owned);
                    }
                    for (k, v) in &attrs {
                        if k.eq_ignore_ascii_case("E")
                            || k.eq_ignore_ascii_case("emailAddress")
                            || k == "1.2.840.113549.1.9.1"
                        {
                            push_unique_email(&mut cert.emails, v);
                        }
                    }
                } else if let Some(addr) = extract_san_email(&value) {
                    push_unique_email(&mut cert.emails, &addr);
                }
            }
            _ => {}
        }
    }
    if let Some(cert) = current {
        certs.push(cert);
    }
    certs.retain(|c| !c.fingerprint.is_empty());
    certs
}

fn parse_gpgsm_timestamp(raw: &str) -> Option<i64> {
    let raw = raw.trim();
    if raw.is_empty() || raw == "0" {
        return None;
    }
    if raw.len() == 15 && raw.as_bytes().get(8) == Some(&b'T') {
        chrono::NaiveDateTime::parse_from_str(raw, "%Y%m%dT%H%M%S")
            .ok()
            .map(|dt| dt.and_utc().timestamp())
    } else {
        raw.parse::<i64>().ok().filter(|&ts| ts > 0)
    }
}

fn push_unique_email(emails: &mut Vec<String>, candidate: &str) {
    let candidate = candidate.trim();
    if candidate.is_empty() || candidate.parse::<lettre::Address>().is_err() {
        return;
    }
    if !emails
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(candidate))
    {
        emails.push(candidate.to_owned());
    }
}

fn extract_san_email(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if let Some(start) = trimmed.rfind('<')
        && let Some(end) = trimmed[start + 1..].find('>')
    {
        let inner = trimmed[start + 1..start + 1 + end].trim();
        if inner.parse::<lettre::Address>().is_ok() {
            return Some(inner.to_owned());
        }
    }
    if trimmed.parse::<lettre::Address>().is_ok() {
        return Some(trimmed.to_owned());
    }
    None
}

fn dn_attr<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

/// Split an RFC 2253 / RFC 4514 Distinguished Name into `(key, value)` pairs,
/// decoding hex-encoded ASN.1 string attributes (`#16...`, `#0C...`, etc.).
fn parse_dn(dn: &str) -> Vec<(String, String)> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in dn.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                if !current.trim().is_empty() {
                    parts.push(current.trim().to_owned());
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        parts.push(current.trim().to_owned());
    }
    parts
        .into_iter()
        .filter_map(|part| {
            let (k, v) = part.split_once('=')?;
            let k = k.trim().to_owned();
            let v = v.trim();
            let v = if let Some(hex) = v.strip_prefix('#') {
                decode_asn1_hex_string(hex).unwrap_or_else(|| v.to_owned())
            } else {
                v.to_owned()
            };
            Some((k, v))
        })
        .collect()
}

fn decode_asn1_hex_string(hex: &str) -> Option<String> {
    if hex.len() < 4 || !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        bytes.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?);
    }
    let tag = bytes[0];
    // IA5String (0x16), UTF8String (0x0C), PrintableString (0x13), T61String (0x14).
    if !matches!(tag, 0x16 | 0x0C | 0x13 | 0x14) {
        return None;
    }
    let (header_len, len) = parse_der_length(&bytes[1..])?;
    let payload = bytes.get(1 + header_len..1 + header_len + len)?;
    Some(String::from_utf8_lossy(payload).into_owned())
}

fn parse_der_length(input: &[u8]) -> Option<(usize, usize)> {
    let &first = input.first()?;
    if first & 0x80 == 0 {
        return Some((1, usize::from(first)));
    }
    let count = usize::from(first & 0x7F);
    if count == 0 || count > std::mem::size_of::<usize>() || input.len() < 1 + count {
        return None;
    }
    let mut len = 0usize;
    for &byte in &input[1..1 + count] {
        len = (len << 8) | usize::from(byte);
    }
    Some((1 + count, len))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmsContentKind {
    Signed,
    Enveloped,
    AuthEnveloped,
}

/// Inspect the outer ContentInfo OID of a DER- or PEM-encoded CMS object.
pub(crate) fn cms_content_type(input: &[u8]) -> Option<CmsContentKind> {
    let owned;
    let der = if is_pem_armored(input) {
        owned = decode_pem(input)?;
        owned.as_slice()
    } else {
        input
    };
    if der.first() != Some(&0x30) {
        return None;
    }
    let rest = skip_tlv_header(&der[1..])?;
    if rest.first() != Some(&0x06) {
        return None;
    }
    let (hdr_len, oid_len) = parse_der_length(&rest[1..])?;
    let oid = rest.get(1 + hdr_len..1 + hdr_len + oid_len)?;
    const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    const ENVELOPED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03];
    const AUTH_ENVELOPED_DATA: &[u8] = &[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x17,
    ];
    match oid {
        SIGNED_DATA => Some(CmsContentKind::Signed),
        ENVELOPED_DATA => Some(CmsContentKind::Enveloped),
        AUTH_ENVELOPED_DATA => Some(CmsContentKind::AuthEnveloped),
        _ => None,
    }
}

fn skip_tlv_header(input: &[u8]) -> Option<&[u8]> {
    let &first = input.first()?;
    if first == 0x80 {
        return Some(&input[1..]);
    }
    let (hdr_len, _) = parse_der_length(input)?;
    input.get(hdr_len..)
}

fn is_pem_armored(bytes: &[u8]) -> bool {
    let trimmed = bytes.iter().position(|b| !b.is_ascii_whitespace());
    matches!(trimmed, Some(i) if bytes[i..].starts_with(b"-----BEGIN "))
}

fn decode_pem(input: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(input).ok()?;
    let mut b64 = String::new();
    let mut inside = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") {
            inside = true;
            continue;
        }
        if trimmed.starts_with("-----END ") {
            break;
        }
        if inside {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return None;
    }
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

pub(crate) fn is_pkcs7_signature_type(mime: &str) -> bool {
    let base = mime.split(';').next().unwrap_or(mime).trim();
    base.eq_ignore_ascii_case("application/pkcs7-signature")
        || base.eq_ignore_ascii_case("application/x-pkcs7-signature")
}

pub(crate) fn is_pkcs7_mime_type(main_type: &str, subtype: &str) -> bool {
    main_type.eq_ignore_ascii_case("application")
        && (subtype.eq_ignore_ascii_case("pkcs7-mime")
            || subtype.eq_ignore_ascii_case("x-pkcs7-mime"))
}

/// Detect whether a stored message uses OpenPGP or S/MIME without running
/// GnuPG.
pub fn detect_protection(
    attachments: &[AttachmentMeta],
    text: Option<&str>,
    html: Option<&str>,
) -> DetectedProtection {
    const PGP_ARMOR: &str = "-----BEGIN PGP MESSAGE-----";
    if text.is_some_and(|t| t.contains(PGP_ARMOR)) || html.is_some_and(|h| h.contains(PGP_ARMOR)) {
        return DetectedProtection::OpenPgpEncrypted;
    }
    let mut pgp_signed = false;
    let mut smime_signed = false;
    let mut smime_encrypted = false;
    for att in attachments {
        let name = att.filename.as_deref().unwrap_or_default();
        let raw_mime = att
            .mime_type
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let base_mime = raw_mime.split(';').next().unwrap_or(&raw_mime).trim();
        if name.eq_ignore_ascii_case("encrypted.asc") || base_mime == "application/pgp-encrypted" {
            return DetectedProtection::OpenPgpEncrypted;
        }
        if name.eq_ignore_ascii_case("signature.asc") || base_mime == "application/pgp-signature" {
            pgp_signed = true;
        }
        if matches!(
            base_mime,
            "application/pkcs7-mime" | "application/x-pkcs7-mime"
        ) || name.eq_ignore_ascii_case("smime.p7m")
        {
            if raw_mime.contains("signed-data") && !raw_mime.contains("enveloped") {
                smime_signed = true;
            } else {
                smime_encrypted = true;
            }
        }
        if is_pkcs7_signature_type(base_mime) || name.eq_ignore_ascii_case("smime.p7s") {
            smime_signed = true;
        }
    }
    if smime_encrypted {
        DetectedProtection::SmimeEncrypted
    } else if smime_signed {
        DetectedProtection::SmimeSigned
    } else if pgp_signed {
        DetectedProtection::OpenPgpSigned
    } else {
        DetectedProtection::None
    }
}

/// Inspect raw MIME bytes to distinguish OpenPGP from S/MIME.
pub fn detect_raw_protocol(raw: &[u8]) -> Option<SecurityProtocol> {
    use mail_parser::MimeHeaders;
    if raw.starts_with(b"-----BEGIN PGP MESSAGE-----") {
        return Some(SecurityProtocol::OpenPgp);
    }
    let parsed = mail_parser::MessageParser::default().parse(raw)?;
    let root = parsed.parts.first()?;
    let ctype = root.content_type()?;
    let main_type = ctype.ctype();
    let subtype = ctype.subtype().unwrap_or_default();
    let protocol = ctype.attribute("protocol").unwrap_or_default();
    if main_type.eq_ignore_ascii_case("multipart") {
        if subtype.eq_ignore_ascii_case("encrypted")
            && protocol.eq_ignore_ascii_case("application/pgp-encrypted")
        {
            return Some(SecurityProtocol::OpenPgp);
        }
        if subtype.eq_ignore_ascii_case("signed") {
            if protocol.eq_ignore_ascii_case("application/pgp-signature") {
                return Some(SecurityProtocol::OpenPgp);
            }
            if is_pkcs7_signature_type(protocol) {
                return Some(SecurityProtocol::Smime);
            }
        }
    }
    if is_pkcs7_mime_type(main_type, subtype) {
        return Some(SecurityProtocol::Smime);
    }
    None
}

/// Peek inside a raw `application/pkcs7-mime` message to tell opaque-signed
/// mail (`SignedData`) from encrypted mail (`EnvelopedData`) without calling
/// `gpgsm`.
pub(crate) fn detect_smime_raw_kind(raw: &[u8]) -> Option<CmsContentKind> {
    use mail_parser::MimeHeaders;
    let parsed = mail_parser::MessageParser::default().parse(raw)?;
    let root = parsed.parts.first()?;
    let ctype = root.content_type()?;
    if !is_pkcs7_mime_type(ctype.ctype(), ctype.subtype().unwrap_or_default()) {
        return None;
    }
    cms_content_type(root.contents())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail_security::MailSecurity;

    #[test]
    fn smime_policy_validation_and_precedence() {
        let fpr = "ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01";
        let expected = "ABCDEF0123456789ABCDEF0123456789ABCDEF01";
        assert_eq!(cert_fingerprint(fpr, false).unwrap(), expected);
        assert!(cert_fingerprint(&format!("--{}", "a".repeat(38)), false).is_err());
        assert!(cert_fingerprint("SHORT", false).is_err());
        assert_eq!(cert_fingerprint("", true).unwrap(), "");

        // Legacy JSON without `smime` still deserializes.
        let legacy: MailSecurity = serde_json::from_str(
            r#"{"signingFingerprint":"","signByDefault":false,"requireEncryption":false,"recipientKeys":{}}"#,
        )
        .unwrap();
        assert!(!legacy.enabled());
        assert!(legacy.smime.identities.is_empty());

        let mut policy = MailSecurity {
            signing_fingerprint: "F".repeat(40),
            sign_by_default: true,
            smime: SmimeSecurity {
                identities: BTreeMap::from([(
                    "  Work@Example.ORG ".into(),
                    SmimeIdentitySecurity {
                        certificate_fingerprint: fpr.into(),
                        encryption_certificate_fingerprint: String::new(),
                        sign_by_default: true,
                        require_encryption: true,
                    },
                )]),
                recipient_certificates: BTreeMap::from([("Bob@Example.org".into(), fpr.into())]),
            },
            ..Default::default()
        };
        policy.validate().unwrap();
        assert_eq!(
            policy
                .smime
                .identity("work@example.org")
                .unwrap()
                .signing_fingerprint(),
            expected
        );
        assert_eq!(
            policy
                .smime
                .identity("work@example.org")
                .unwrap()
                .encryption_fingerprint(),
            expected
        );
        assert_eq!(
            policy.effective_for("work@example.org"),
            Some(EffectiveSecurity {
                protocol: SecurityProtocol::Smime,
                sign: true,
                encrypt: true,
            })
        );
        assert_eq!(
            policy.effective_for("personal@example.org"),
            Some(EffectiveSecurity {
                protocol: SecurityProtocol::OpenPgp,
                sign: true,
                encrypt: false,
            })
        );
        // Empty disabled S/MIME identity entries are dropped during validation.
        policy
            .smime
            .identities
            .insert("empty@example.org".into(), SmimeIdentitySecurity::default());
        policy.validate().unwrap();
        assert!(!policy.smime.identities.contains_key("empty@example.org"));
    }

    #[test]
    fn parses_gpgsm_colon_listings_and_dn_emails() {
        let fpr = "A".repeat(40);
        let issuer_fpr = "B".repeat(40);
        // Hex-encoded IA5String for "alice@example.org" (17 bytes = 0x11).
        let hex_email = "1611616c696365406578616d706c652e6f7267";
        let listing = format!(
            "crs:f:2048:1:0011223344556677:20250101T000000:20300101T000000:01::CN=Example Root CA,O=Example::esES:\n\
             fpr:::::::::{fpr}:\n\
             uid:::::::::CN=Alice Smith,O=Example Corp,1.2.840.113549.1.9.1=#{hex_email}:\n\
             uid:::::::::<alice-alt@example.org>:\n\
             uid:::::::::Bad\r\nInjected <evil@example.org>:\n\
             crt:e:2048:1:8899AABBCCDDEEFF:20200101T000000:20210101T000000:02::CN=Old CA::sS:\n\
             fpr:::::::::{issuer_fpr}:\n\
             uid:::::::::CN=Expired User,emailAddress=old@example.org:\n"
        );
        let certs = parse_cert_listing(&listing, 1_750_000_000);
        assert_eq!(certs.len(), 2);
        let alice = &certs[0];
        assert!(alice.has_secret);
        assert!(alice.valid);
        assert!(!alice.expired);
        assert!(!alice.revoked);
        assert!(alice.can_sign);
        assert!(alice.can_encrypt);
        assert_eq!(alice.common_name.as_deref(), Some("Alice Smith"));
        assert_eq!(alice.organization.as_deref(), Some("Example Corp"));
        assert_eq!(alice.issuer_name.as_deref(), Some("Example Root CA"));
        assert!(alice.claims_email("alice@example.org"));
        assert!(alice.claims_email("ALICE-ALT@EXAMPLE.ORG"));
        assert!(!alice.claims_email("evil@example.org"));

        let old = &certs[1];
        assert!(!old.has_secret);
        assert!(old.expired);
        assert!(!old.valid);
        assert!(old.can_sign);
        assert!(!old.can_encrypt);
        assert!(old.claims_email("old@example.org"));
    }

    #[test]
    fn parses_smime_verify_statuses_and_fails_closed_on_badsig() {
        let fpr = "C".repeat(40);
        let cert = CertificateInfo {
            fingerprint: fpr.clone(),
            common_name: Some("Alice".into()),
            issuer_name: Some("Example CA".into()),
            emails: vec!["alice@example.org".into()],
            valid: true,
            can_sign: true,
            can_encrypt: true,
            ..Default::default()
        };
        let valid_status = format!(
            "[GNUPG:] GOODSIG {fpr} CN=Alice\n\
             [GNUPG:] VALIDSIG {fpr} 2026-12-01 1796083200 0 0 0 1 8 00 {fpr}\n\
             [GNUPG:] TRUST_FULLY\n"
        );
        let parsed =
            parse_smime_verify_status(&valid_status, Some(&cert), Some("alice@example.org"))
                .unwrap();
        assert_eq!(
            parsed.signer.as_ref().unwrap().validity,
            SignatureValidity::Valid
        );

        let mismatch =
            parse_smime_verify_status(&valid_status, Some(&cert), Some("mallory@example.org"))
                .unwrap();
        assert_eq!(
            mismatch.signer.as_ref().unwrap().validity,
            SignatureValidity::AddressMismatch
        );

        let untrusted_status = valid_status.replace("TRUST_FULLY", "TRUST_UNDEFINED");
        let untrusted =
            parse_smime_verify_status(&untrusted_status, Some(&cert), Some("alice@example.org"))
                .unwrap();
        assert_eq!(
            untrusted.signer.as_ref().unwrap().validity,
            SignatureValidity::Untrusted
        );

        let sha1_status = valid_status.replace(" 1 8 00 ", " 1 1.3.14.3.2.26 00 ");
        let weak = parse_smime_verify_status(&sha1_status, Some(&cert), Some("alice@example.org"))
            .unwrap();
        assert_eq!(
            weak.signer.as_ref().unwrap().validity,
            SignatureValidity::WeakHash
        );

        let revoked_status = format!("[GNUPG:] REVKEYSIG {fpr} CN=Alice\n{valid_status}");
        let revoked =
            parse_smime_verify_status(&revoked_status, Some(&cert), Some("alice@example.org"))
                .unwrap();
        assert_eq!(
            revoked.signer.as_ref().unwrap().validity,
            SignatureValidity::Revoked
        );

        let bad_status = format!("[GNUPG:] BADSIG {fpr} CN=Alice\n");
        assert!(
            parse_smime_verify_status(&bad_status, Some(&cert), Some("alice@example.org")).is_err()
        );

        assert!(smime_decryption_okay(
            "[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] END_DECRYPTION\n"
        ));
        assert!(!smime_decryption_okay(
            "[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] DECRYPTION_FAILED\n[GNUPG:] END_DECRYPTION\n"
        ));

        let imported = parse_import_ok(&format!(
            "[GNUPG:] IMPORT_OK 1 {fpr}\n[GNUPG:] IMPORT_OK 17 {fpr}\n"
        ));
        assert_eq!(imported, vec![(fpr.clone(), 1), (fpr, 17)]);
    }

    #[test]
    fn sniffs_cms_content_types_and_protection_metadata() {
        // Short definite DER SEQUENCE { OID signedData }
        let signed = [
            0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
        ];
        assert_eq!(cms_content_type(&signed), Some(CmsContentKind::Signed));

        // Indefinite-length BER SEQUENCE { OID envelopedData }
        let enveloped = [
            0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03, 0x00,
            0x00,
        ];
        assert_eq!(
            cms_content_type(&enveloped),
            Some(CmsContentKind::Enveloped)
        );

        // Long definite DER SEQUENCE { OID authEnvelopedData }
        let auth_env = [
            0x30, 0x81, 0x0d, 0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10,
            0x01, 0x17,
        ];
        assert_eq!(
            cms_content_type(&auth_env),
            Some(CmsContentKind::AuthEnveloped)
        );

        let att = |name: &str, mime: &str| AttachmentMeta {
            id: 1,
            filename: Some(name.into()),
            mime_type: Some(mime.into()),
            size: Some(10),
            is_inline: false,
            in_body: false,
        };
        assert_eq!(
            detect_protection(
                &[att("smime.p7s", "application/pkcs7-signature")],
                None,
                None
            ),
            DetectedProtection::SmimeSigned
        );
        assert_eq!(
            detect_protection(
                &[att(
                    "smime.p7m",
                    "application/pkcs7-mime; smime-type=signed-data"
                )],
                None,
                None
            ),
            DetectedProtection::SmimeSigned
        );
        assert_eq!(
            detect_protection(
                &[att(
                    "smime.p7m",
                    "application/pkcs7-mime; smime-type=enveloped-data"
                )],
                None,
                None
            ),
            DetectedProtection::SmimeEncrypted
        );
        assert_eq!(
            detect_protection(
                &[att("signature.asc", "application/pgp-signature")],
                None,
                None
            ),
            DetectedProtection::OpenPgpSigned
        );
        assert_eq!(
            detect_protection(&[], Some("-----BEGIN PGP MESSAGE-----\n..."), None),
            DetectedProtection::OpenPgpEncrypted
        );
        assert_eq!(
            detect_protection(&[], Some("Hello"), None),
            DetectedProtection::None
        );

        let smime_raw = b"From: alice@example.org\r\nContent-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; boundary=b\r\n\r\n--b\r\n\r\n--b--\r\n";
        assert_eq!(
            detect_raw_protocol(smime_raw),
            Some(SecurityProtocol::Smime)
        );
        let pgp_raw = b"From: alice@example.org\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=b\r\n\r\n--b\r\n\r\n--b--\r\n";
        assert_eq!(
            detect_raw_protocol(pgp_raw),
            Some(SecurityProtocol::OpenPgp)
        );
    }

    #[tokio::test]
    async fn smime_roundtrip_import_verify_encrypt_and_tampering() {
        use std::process::Command;

        if Command::new("gpgsm")
            .arg("--version")
            .output()
            .is_err_and(|_| true)
            || !Command::new("gpgsm")
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
            || !Command::new("openssl")
                .arg("version")
                .output()
                .is_ok_and(|o| o.status.success())
        {
            eprintln!("skipped: gpgsm and openssl are required for live S/MIME test");
            return;
        }

        let work = tempfile::tempdir().unwrap();
        let home = work.path().join("gnupg");
        std::fs::create_dir_all(&home).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let untrusted_home = work.path().join("untrusted");
        std::fs::create_dir_all(&untrusted_home).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&untrusted_home, std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }

        let openssl = |args: &[&str]| {
            let out = Command::new("openssl")
                .current_dir(work.path())
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "openssl {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        // CA
        openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.crt",
            "-days",
            "2",
            "-subj",
            "/CN=Test Smime CA/O=Example",
        ]);
        // Alice
        std::fs::write(
            work.path().join("alice.ext"),
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=emailProtection\nsubjectAltName=email:alice@example.org\n",
        )
        .unwrap();
        openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "alice.key",
            "-out",
            "alice.csr",
            "-subj",
            "/CN=Alice Smith/emailAddress=alice@example.org",
        ]);
        openssl(&[
            "x509",
            "-req",
            "-in",
            "alice.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "alice.crt",
            "-days",
            "2",
            "-extfile",
            "alice.ext",
        ]);
        openssl(&[
            "pkcs12",
            "-export",
            "-passout",
            "pass:",
            "-inkey",
            "alice.key",
            "-in",
            "alice.crt",
            "-certfile",
            "ca.crt",
            "-out",
            "alice.p12",
        ]);
        // Bob
        std::fs::write(
            work.path().join("bob.ext"),
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=emailProtection\nsubjectAltName=email:bob@example.org\n",
        )
        .unwrap();
        openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "bob.key",
            "-out",
            "bob.csr",
            "-subj",
            "/CN=Bob Jones/emailAddress=bob@example.org",
        ]);
        openssl(&[
            "x509",
            "-req",
            "-in",
            "bob.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "bob.crt",
            "-days",
            "2",
            "-extfile",
            "bob.ext",
        ]);
        openssl(&[
            "pkcs12",
            "-export",
            "-passout",
            "pass:",
            "-inkey",
            "bob.key",
            "-in",
            "bob.crt",
            "-certfile",
            "ca.crt",
            "-out",
            "bob.p12",
        ]);

        let gpgsm = Gpgsm {
            home: Some(home.clone()),
        };
        let ca_bytes = std::fs::read(work.path().join("ca.crt")).unwrap();
        let ca_imported = gpgsm.import_certificate(&ca_bytes, false).await.unwrap();
        let ca_fpr = ca_imported[0].fingerprint.clone();
        std::fs::write(home.join("trustlist.txt"), format!("{ca_fpr} S\n")).unwrap();

        let alice_p12 = std::fs::read(work.path().join("alice.p12")).unwrap();
        let alice_imported = gpgsm.import_certificate(&alice_p12, false).await.unwrap();
        let alice_fpr = alice_imported
            .iter()
            .find(|c| c.has_secret)
            .unwrap()
            .fingerprint
            .clone();

        let bob_p12 = std::fs::read(work.path().join("bob.p12")).unwrap();
        let bob_imported = gpgsm.import_certificate(&bob_p12, false).await.unwrap();
        let bob_fpr = bob_imported
            .iter()
            .find(|c| c.has_secret)
            .unwrap()
            .fingerprint
            .clone();

        let raw = mail_builder::MessageBuilder::new()
            .from("alice@example.org")
            .to("bob@example.org")
            .subject("S/MIME subject")
            .text_body("Secret S/MIME text: café")
            .attachment("text/plain", "secret.txt", b"secret attachment".to_vec())
            .write_to_vec()
            .unwrap();
        let recipients = vec![Address {
            name: None,
            email: "bob@example.org".into(),
        }];
        let mut policy = MailSecurity {
            smime: SmimeSecurity {
                identities: BTreeMap::from([(
                    "alice@example.org".into(),
                    SmimeIdentitySecurity {
                        certificate_fingerprint: alice_fpr.clone(),
                        encryption_certificate_fingerprint: String::new(),
                        sign_by_default: true,
                        require_encryption: false,
                    },
                )]),
                recipient_certificates: BTreeMap::from([("bob@example.org".into(), bob_fpr)]),
            },
            ..Default::default()
        };

        // Clear-signed roundtrip
        let signed = gpgsm
            .protect(&raw, &policy, "alice@example.org", &recipients)
            .await
            .unwrap();
        let opened = gpgsm
            .open_message(&signed, Some("alice@example.org"), false)
            .await
            .unwrap();
        assert_eq!(
            opened.signer.as_ref().unwrap().validity,
            SignatureValidity::Valid
        );
        assert!(opened.text.contains("café"));
        assert!(opened.collectible_cert.is_some());

        // Wrong sender email -> AddressMismatch
        let mismatch = gpgsm
            .open_message(&signed, Some("other@example.org"), false)
            .await
            .unwrap();
        assert_eq!(
            mismatch.signer.as_ref().unwrap().validity,
            SignatureValidity::AddressMismatch
        );

        // Tampered clear-signed fails closed
        let tampered = String::from_utf8(signed.clone())
            .unwrap()
            .replace("Secret S/MIME text", "Altered S/MIME text");
        assert!(
            gpgsm
                .open_message(tampered.as_bytes(), Some("alice@example.org"), false)
                .await
                .is_err()
        );

        // Untrusted CA -> Untrusted with signer info shown
        let untrusted_engine = Gpgsm {
            home: Some(untrusted_home),
        };
        let untrusted_opened = untrusted_engine
            .open_message(&signed, Some("alice@example.org"), false)
            .await
            .unwrap();
        assert_eq!(
            untrusted_opened.signer.as_ref().unwrap().validity,
            SignatureValidity::Untrusted
        );

        // Sign-then-encrypt roundtrip
        policy
            .smime
            .identities
            .get_mut("alice@example.org")
            .unwrap()
            .require_encryption = true;
        let encrypted = gpgsm
            .protect(&raw, &policy, "alice@example.org", &recipients)
            .await
            .unwrap();
        let wire = String::from_utf8_lossy(&encrypted);
        assert!(wire.contains("application/pkcs7-mime"));
        assert!(!wire.contains("Secret S/MIME text"));
        assert!(!wire.contains("secret attachment"));
        let verify_only = gpgsm
            .open_message(&encrypted, Some("alice@example.org"), true)
            .await
            .unwrap();
        assert!(verify_only.encrypted);
        assert!(verify_only.text.is_empty());
        let decrypted = gpgsm
            .open_message(&encrypted, Some("alice@example.org"), false)
            .await
            .unwrap();
        assert!(decrypted.encrypted);
        assert!(decrypted.text.contains("café"));
        assert_eq!(
            decrypted.signer.as_ref().unwrap().validity,
            SignatureValidity::Valid
        );

        // Opaque-signed via openssl cms -sign -nodetach
        let in_path = work.path().join("plain.eml");
        let opaque_path = work.path().join("opaque.eml");
        std::fs::write(&in_path, b"Content-Type: text/plain\r\n\r\nOpaque body\r\n").unwrap();
        openssl(&[
            "cms",
            "-sign",
            "-nodetach",
            "-signer",
            "alice.crt",
            "-inkey",
            "alice.key",
            "-certfile",
            "ca.crt",
            "-md",
            "sha256",
            "-in",
            in_path.to_str().unwrap(),
            "-out",
            opaque_path.to_str().unwrap(),
            "-outform",
            "SMIME",
        ]);
        let opaque_bytes = std::fs::read(&opaque_path).unwrap();
        let opaque_opened = gpgsm
            .open_message(&opaque_bytes, Some("alice@example.org"), false)
            .await
            .unwrap();
        assert!(opaque_opened.text.contains("Opaque body"));
        assert_eq!(
            opaque_opened.signer.as_ref().unwrap().validity,
            SignatureValidity::Valid
        );
    }
}
