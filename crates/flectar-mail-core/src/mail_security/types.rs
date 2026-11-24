//! Unified mail security types shared across OpenPGP, S/MIME, transports, and UI.

use crate::error::{CoreError, Result};
use crate::models::Address;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(crate) const MAX_CRYPTO_BYTES: usize = 100 * 1024 * 1024;
pub(crate) const MAX_CERT_IMPORT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SecurityProtocol {
    #[default]
    None,
    OpenPgp,
    Smime,
}

impl SecurityProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::OpenPgp => "openpgp",
            Self::Smime => "smime",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "openpgp" | "pgp" => Self::OpenPgp,
            "smime" | "s/mime" => Self::Smime,
            _ => Self::None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct OpenPgpIdentityPolicy {
    pub signing_fingerprint: String,
    pub sign_by_default: bool,
    pub require_encryption: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SmimeIdentityPolicy {
    pub signing_cert_fingerprint: String,
    /// Optional separate encryption certificate for enterprise dual-cert PKIs.
    /// Falls back to `signing_cert_fingerprint` when `None` or empty.
    pub encryption_cert_fingerprint: Option<String>,
    pub sign_by_default: bool,
    pub require_encryption: bool,
}

impl SmimeIdentityPolicy {
    pub fn effective_encryption_cert(&self) -> &str {
        self.encryption_cert_fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| self.signing_cert_fingerprint.trim())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct IdentitySecurity {
    pub protocol: SecurityProtocol,
    pub openpgp: OpenPgpIdentityPolicy,
    pub smime: SmimeIdentityPolicy,
}

impl IdentitySecurity {
    pub fn sign_by_default(&self) -> bool {
        match self.protocol {
            SecurityProtocol::None => false,
            SecurityProtocol::OpenPgp => self.openpgp.sign_by_default,
            SecurityProtocol::Smime => self.smime.sign_by_default,
        }
    }

    pub fn require_encryption(&self) -> bool {
        match self.protocol {
            SecurityProtocol::None => false,
            SecurityProtocol::OpenPgp => self.openpgp.require_encryption,
            SecurityProtocol::Smime => self.smime.require_encryption,
        }
    }

    pub fn enabled(&self) -> bool {
        self.sign_by_default() || self.require_encryption()
    }

    pub fn validate(&mut self) -> Result<()> {
        let pgp_required = self.protocol == SecurityProtocol::OpenPgp && self.enabled();
        self.openpgp.signing_fingerprint =
            normalize_openpgp_fingerprint(&self.openpgp.signing_fingerprint, !pgp_required)?;

        self.smime.signing_cert_fingerprint =
            normalize_sha256_fingerprint(&self.smime.signing_cert_fingerprint, true)?;
        if let Some(enc) = self.smime.encryption_cert_fingerprint.as_deref() {
            let trimmed = enc.trim();
            if trimmed.is_empty() {
                self.smime.encryption_cert_fingerprint = None;
            } else {
                self.smime.encryption_cert_fingerprint =
                    Some(normalize_sha256_fingerprint(trimmed, false)?);
            }
        }
        Ok(())
    }
}

/// Account-level mail security configuration.
///
/// Legacy top-level OpenPGP fields (`signing_fingerprint`, `sign_by_default`,
/// `require_encryption`) are retained for backwards compatibility with existing
/// profiles and act as the fallback policy for identities without an explicit
/// entry in `identities`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct MailSecurity {
    pub signing_fingerprint: String,
    pub sign_by_default: bool,
    pub require_encryption: bool,
    /// Explicitly verified email -> full primary OpenPGP fingerprint bindings.
    pub recipient_keys: BTreeMap<String, String>,
    /// Per-sender-identity security settings keyed by lowercase email.
    pub identities: BTreeMap<String, IdentitySecurity>,
}

impl MailSecurity {
    /// Legacy account-level OpenPGP enabled check.
    pub fn enabled(&self) -> bool {
        self.sign_by_default
            || self.require_encryption
            || self.identities.values().any(IdentitySecurity::enabled)
    }

    /// Resolve the security policy for `sender_email`.
    pub fn for_identity(&self, sender_email: &str) -> IdentitySecurity {
        let key = sender_email.trim().to_ascii_lowercase();
        if let Some(identity) = self.identities.get(&key) {
            return identity.clone();
        }
        if self.sign_by_default || self.require_encryption || !self.signing_fingerprint.is_empty() {
            return IdentitySecurity {
                protocol: if self.sign_by_default || self.require_encryption {
                    SecurityProtocol::OpenPgp
                } else {
                    SecurityProtocol::None
                },
                openpgp: OpenPgpIdentityPolicy {
                    signing_fingerprint: self.signing_fingerprint.clone(),
                    sign_by_default: self.sign_by_default,
                    require_encryption: self.require_encryption,
                },
                smime: SmimeIdentityPolicy::default(),
            };
        }
        IdentitySecurity::default()
    }

    pub fn validate(&mut self) -> Result<()> {
        let legacy_enabled = self.sign_by_default || self.require_encryption;
        self.signing_fingerprint =
            normalize_openpgp_fingerprint(&self.signing_fingerprint, !legacy_enabled)?;
        if self.recipient_keys.len() > 500 {
            return Err(CoreError::Other("OpenPGP: Too many recipient keys".into()));
        }
        let mut keys = BTreeMap::new();
        for (email, key) in &self.recipient_keys {
            let email = email.trim().to_lowercase();
            if email.parse::<lettre::Address>().is_err() {
                return Err(CoreError::Other(
                    "OpenPGP: Invalid recipient email address".into(),
                ));
            }
            if keys
                .insert(email, normalize_openpgp_fingerprint(key, false)?)
                .is_some()
            {
                return Err(CoreError::Other(
                    "OpenPGP: Duplicate recipient address".into(),
                ));
            }
        }
        self.recipient_keys = keys;

        if self.identities.len() > 200 {
            return Err(CoreError::Other(
                "Mail security: Too many sender identities".into(),
            ));
        }
        let mut normalized = BTreeMap::new();
        for (email, mut identity) in std::mem::take(&mut self.identities) {
            let email = email.trim().to_ascii_lowercase();
            if email.parse::<lettre::Address>().is_err() {
                return Err(CoreError::Other(
                    "Mail security: Invalid sender identity email address".into(),
                ));
            }
            identity.validate()?;
            if normalized.insert(email, identity).is_some() {
                return Err(CoreError::Other(
                    "Mail security: Duplicate sender identity".into(),
                ));
            }
        }
        self.identities = normalized;
        Ok(())
    }
}

/// Queue-time pinned protection plan persisted in `pending_actions.payload["mailSecurity"]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct OutgoingSecurityPlan {
    pub protocol: SecurityProtocol,
    pub sign: bool,
    pub encrypt: bool,
    pub sender_email: String,
    pub openpgp_signing_fingerprint: String,
    pub openpgp_recipient_keys: BTreeMap<String, String>,
    pub smime_signing_cert: String,
    pub smime_encryption_cert: String,
}

impl OutgoingSecurityPlan {
    pub fn enabled(&self) -> bool {
        self.protocol != SecurityProtocol::None && (self.sign || self.encrypt)
    }

    pub fn from_identity(
        sender_email: &str,
        account_security: &MailSecurity,
        protocol_override: Option<SecurityProtocol>,
        sign_override: Option<bool>,
        encrypt_override: Option<bool>,
    ) -> Self {
        let identity = account_security.for_identity(sender_email);
        let protocol = protocol_override.unwrap_or(identity.protocol);
        let sign = match protocol {
            SecurityProtocol::None => false,
            SecurityProtocol::OpenPgp => sign_override.unwrap_or(identity.openpgp.sign_by_default),
            SecurityProtocol::Smime => sign_override.unwrap_or(identity.smime.sign_by_default),
        };
        let encrypt = match protocol {
            SecurityProtocol::None => false,
            SecurityProtocol::OpenPgp => {
                encrypt_override.unwrap_or(identity.openpgp.require_encryption)
            }
            SecurityProtocol::Smime => {
                encrypt_override.unwrap_or(identity.smime.require_encryption)
            }
        };
        let openpgp_fpr = if !identity.openpgp.signing_fingerprint.is_empty() {
            identity.openpgp.signing_fingerprint.clone()
        } else {
            account_security.signing_fingerprint.clone()
        };
        Self {
            protocol,
            sign,
            encrypt,
            sender_email: sender_email.trim().to_ascii_lowercase(),
            openpgp_signing_fingerprint: openpgp_fpr,
            openpgp_recipient_keys: account_security.recipient_keys.clone(),
            smime_signing_cert: identity.smime.signing_cert_fingerprint.clone(),
            smime_encryption_cert: identity.smime.effective_encryption_cert().to_owned(),
        }
    }

    pub fn from_legacy_mail_security(sender_email: &str, legacy: &MailSecurity) -> Self {
        Self::from_identity(sender_email, legacy, None, None, None)
    }

    pub fn to_legacy_openpgp_policy(&self) -> MailSecurity {
        MailSecurity {
            signing_fingerprint: self.openpgp_signing_fingerprint.clone(),
            sign_by_default: self.sign,
            require_encryption: self.encrypt,
            recipient_keys: self.openpgp_recipient_keys.clone(),
            identities: BTreeMap::new(),
        }
    }

    /// Deserialize from `pending_actions.payload["mailSecurity"]`, seamlessly
    /// supporting both the new `OutgoingSecurityPlan` format and pre-upgrade
    /// `MailSecurity` JSON payloads.
    pub fn from_payload_value(value: &serde_json::Value, fallback_sender: &str) -> Result<Self> {
        if value.get("protocol").is_some() {
            let mut plan: OutgoingSecurityPlan = serde_json::from_value(value.clone())?;
            if plan.sender_email.is_empty() {
                plan.sender_email = fallback_sender.trim().to_ascii_lowercase();
            }
            Ok(plan)
        } else {
            let legacy: MailSecurity = serde_json::from_value(value.clone())?;
            Ok(Self::from_legacy_mail_security(fallback_sender, &legacy))
        }
    }
}

/// Independent encrypted copy for a single Bcc recipient.
#[derive(Debug, Clone)]
pub struct BccDelivery {
    pub recipient: Address,
    /// RFC 5322 message encrypted solely to `recipient` (Bcc header stripped).
    pub raw: Vec<u8>,
}

/// Output of `protect_draft`. When S/MIME encryption is active with `Bcc:`
/// recipients, each unique Bcc recipient gets its own independent CMS envelope
/// so Bcc identities never leak via CMS `RecipientInfos`.
#[derive(Debug, Clone)]
pub struct ProtectedOutgoing {
    /// Primary RFC 5322 message for `To + Cc` (and single `Sent` folder copy).
    pub primary_raw: Vec<u8>,
    /// Independent per-Bcc CMS-encrypted messages when S/MIME encryption is active.
    pub bcc_deliveries: Vec<BccDelivery>,
}

impl ProtectedOutgoing {
    pub fn plain(raw: Vec<u8>) -> Self {
        Self {
            primary_raw: raw,
            bcc_deliveries: Vec::new(),
        }
    }

    pub fn has_split_bcc(&self) -> bool {
        !self.bcc_deliveries.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EncryptionState {
    None,
    Encrypted,
    Decrypted,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SignatureState {
    None,
    ValidTrusted,
    ValidExpired,
    ValidUntrusted,
    ValidEmailMismatch,
    ValidUnknownSigner,
    Invalid(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignerIdentity {
    pub name: String,
    pub organization: String,
    pub email: String,
    pub issuer_cn: String,
    pub issuer_dn: String,
    pub fingerprint: String,
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub trust_state: CertificateTrustState,
    pub certificate_id: Option<i64>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageSecurityStatus {
    pub protocol: SecurityProtocol,
    pub encryption: EncryptionState,
    pub signature: SignatureState,
    pub signer: Option<SignerIdentity>,
    pub summary: String,
    pub outer_headers_unauthenticated: bool,
    pub requires_unlock: bool,
    pub collected_certs: usize,
}

impl Default for MessageSecurityStatus {
    fn default() -> Self {
        Self {
            protocol: SecurityProtocol::None,
            encryption: EncryptionState::None,
            signature: SignatureState::None,
            signer: None,
            summary: String::new(),
            outer_headers_unauthenticated: false,
            requires_unlock: false,
            collected_certs: 0,
        }
    }
}

/// Decrypted attachment held strictly in memory (never written to SQLite or FTS).
#[derive(Debug, Clone)]
pub struct InMemoryAttachment {
    pub filename: String,
    pub mime_type: String,
    pub content_id: Option<String>,
    pub is_inline: bool,
    pub bytes: Vec<u8>,
}

/// Result of verifying and/or decrypting an S/MIME or OpenPGP message.
#[derive(Debug, Clone)]
pub struct OpenedMessage {
    pub security: MessageSecurityStatus,
    pub text: String,
    pub html: Option<String>,
    pub attachments: Vec<InMemoryAttachment>,
    /// Human-readable one-line status summary.
    pub status: String,
    /// Authenticated inner MIME, retained only in memory until explicit export.
    pub mime: Vec<u8>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CertificateTrustState {
    #[default]
    Default,
    Trusted,
    Distrusted,
}

impl CertificateTrustState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Trusted => "trusted",
            Self::Distrusted => "distrusted",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "trusted" => Self::Trusted,
            "distrusted" => Self::Distrusted,
            _ => Self::Default,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateSource {
    ImportedPersonal,
    ImportedRecipient,
    ImportedCa,
    CollectedMail,
}

impl CertificateSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ImportedPersonal => "imported_personal",
            Self::ImportedRecipient => "imported_recipient",
            Self::ImportedCa => "imported_ca",
            Self::CollectedMail => "collected_mail",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "imported_personal" => Self::ImportedPersonal,
            "imported_recipient" => Self::ImportedRecipient,
            "imported_ca" => Self::ImportedCa,
            _ => Self::CollectedMail,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmimeCertificateInfo {
    pub id: i64,
    pub sha256_fpr: String,
    pub sha1_fpr: String,
    pub subject_cn: String,
    pub subject_org: String,
    pub subject_dn: String,
    pub issuer_cn: String,
    pub issuer_dn: String,
    pub serial_hex: String,
    pub not_before: i64,
    pub not_after: i64,
    pub can_sign: bool,
    pub can_encrypt: bool,
    pub is_ca: bool,
    pub is_personal: bool,
    pub source: CertificateSource,
    pub trust_state: CertificateTrustState,
    pub emails: Vec<String>,
    pub expired: bool,
    pub not_yet_valid: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmimeImportSummary {
    pub personal_imported: usize,
    pub ca_imported: usize,
    pub recipient_imported: usize,
    pub fingerprints: Vec<String>,
    pub matched_emails: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientSecurityReadiness {
    pub email: String,
    pub ready: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComposeSecurityReadiness {
    pub protocol: SecurityProtocol,
    pub sign: bool,
    pub encrypt: bool,
    pub sender_ready: bool,
    pub sender_detail: String,
    pub recipients: Vec<RecipientSecurityReadiness>,
    pub can_send: bool,
}

pub(crate) fn normalize_openpgp_fingerprint(value: &str, allow_empty: bool) -> Result<String> {
    let value: String = value.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if (allow_empty && value.is_empty())
        || (matches!(value.len(), 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        Ok(value.to_ascii_uppercase())
    } else {
        Err(CoreError::Other(
            "OpenPGP: Use the full 40- or 64-digit key fingerprint".into(),
        ))
    }
}

pub(crate) fn normalize_sha256_fingerprint(value: &str, allow_empty: bool) -> Result<String> {
    let value: String = value
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != ':')
        .collect();
    if (allow_empty && value.is_empty())
        || (value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        Ok(value.to_ascii_uppercase())
    } else {
        Err(CoreError::Other(
            "S/MIME: Use a valid 64-character SHA-256 certificate fingerprint".into(),
        ))
    }
}

pub(crate) fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub(crate) fn format_fingerprint_colons(hex: &str) -> String {
    hex.as_bytes()
        .chunks(2)
        .filter_map(|chunk| std::str::from_utf8(chunk).ok())
        .collect::<Vec<_>>()
        .join(":")
}
