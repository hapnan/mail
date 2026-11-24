//! Unified end-to-end mail security supporting both OpenPGP/MIME (desktop
//! GnuPG) and built-in Rust S/MIME (all desktop and mobile platforms).

pub mod openpgp;
pub mod smime;
pub mod types;

pub use openpgp::{Gpg, decode_colon};
pub use types::{
    BccDelivery, CertificateSource, CertificateTrustState, ComposeSecurityReadiness,
    EncryptionState, IdentitySecurity, InMemoryAttachment, MailSecurity, MessageSecurityStatus,
    OpenPgpIdentityPolicy, OpenedMessage, OutgoingSecurityPlan, ProtectedOutgoing,
    RecipientSecurityReadiness, SecurityProtocol, SignatureState, SignerIdentity,
    SmimeCertificateInfo, SmimeIdentityPolicy, SmimeImportSummary,
};

use crate::{
    Core,
    config::Paths,
    db::{Db, repo},
    error::{CoreError, Result},
    models::Address,
};
use smime::{BuiltinSmimeBackend, SmimeBackend};
use types::MAX_CRYPTO_BYTES;

fn error(message: &str) -> CoreError {
    CoreError::Other(format!("Mail security: {message}"))
}

/// Split transport headers from the complete canonical MIME entity.
pub(crate) fn split_entity(raw: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let at = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| error("Malformed MIME headers"))?;
    let header = std::str::from_utf8(&raw[..at]).map_err(|_| error("Invalid MIME headers"))?;
    let mut outer = String::new();
    let mut content = String::new();
    let mut is_content = false;
    for line in header.split("\r\n") {
        if !line.starts_with([' ', '\t']) {
            is_content = line.to_ascii_lowercase().starts_with("content-");
        }
        let target = if is_content { &mut content } else { &mut outer };
        target.push_str(line);
        target.push_str("\r\n");
    }
    content.push_str("\r\n");
    let entity = [content.as_bytes(), &raw[at + 4..]].concat();
    Ok((outer.into_bytes(), entity))
}

pub(crate) fn multipart(
    kind: &str,
    protocol: &str,
    micalg: Option<&str>,
    first: &[u8],
    second: &[u8],
) -> Vec<u8> {
    let boundary = format!("flectar-{:032x}", rand::random::<u128>());
    let alg = micalg
        .map(|s| format!("; micalg=\"{s}\""))
        .unwrap_or_default();
    let mut out = format!(
        "Content-Type: multipart/{kind}; protocol=\"{protocol}\"{alg}; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n"
    )
    .into_bytes();
    out.extend(first);
    out.extend(format!("\r\n--{boundary}\r\n").as_bytes());
    out.extend(second);
    out.extend(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

pub fn without_bcc(raw: &[u8]) -> Result<Vec<u8>> {
    let at = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| error("Malformed message"))?;
    let mut result = Vec::new();
    let mut skip = false;
    for line in raw[..at].split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if !line.starts_with(b" ") && !line.starts_with(b"\t") {
            skip = line
                .get(..4)
                .is_some_and(|v| v.eq_ignore_ascii_case(b"bcc:"));
        }
        if !skip {
            result.extend(line);
            result.extend(b"\r\n");
        }
    }
    result.extend(b"\r\n");
    result.extend(&raw[at + 4..]);
    Ok(result)
}

/// Borrow the original MIME when no Bcc header needs removal before SMTP.
pub(crate) fn without_bcc_for_delivery(raw: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>> {
    let at = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| error("Malformed message"))?;
    if raw[..at].split(|b| *b == b'\n').any(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        line.get(..4)
            .is_some_and(|v| v.eq_ignore_ascii_case(b"bcc:"))
    }) {
        Ok(std::borrow::Cow::Owned(without_bcc(raw)?))
    } else {
        Ok(std::borrow::Cow::Borrowed(raw))
    }
}

/// Replace/adjust `To`, `Cc`, `Bcc`, and `Message-ID` headers on a raw RFC 5322
/// message for isolated Gmail API per-Bcc delivery so Gmail routes strictly to
/// that single Bcc recipient without re-delivering to `To`/`Cc`.
pub(crate) fn rewrite_headers_for_gmail_bcc(
    raw: &[u8],
    single_bcc: &str,
    derived_message_id: &str,
) -> Result<Vec<u8>> {
    let at = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| error("Malformed message"))?;
    let mut result = Vec::with_capacity(raw.len() + 128);
    let mut skip = false;
    for line in raw[..at].split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if !line.starts_with(b" ") && !line.starts_with(b"\t") {
            let lower = String::from_utf8_lossy(line).to_ascii_lowercase();
            skip = lower.starts_with("to:")
                || lower.starts_with("cc:")
                || lower.starts_with("bcc:")
                || lower.starts_with("message-id:");
        }
        if !skip {
            result.extend_from_slice(line);
            result.extend_from_slice(b"\r\n");
        }
    }
    result.extend_from_slice(b"To: undisclosed-recipients:;\r\n");
    result.extend_from_slice(format!("Bcc: <{single_bcc}>\r\n").as_bytes());
    let mid = if derived_message_id.starts_with('<') && derived_message_id.ends_with('>') {
        derived_message_id.to_owned()
    } else {
        format!("<{derived_message_id}>")
    };
    result.extend_from_slice(format!("Message-ID: {mid}\r\n").as_bytes());
    result.extend_from_slice(b"\r\n");
    result.extend_from_slice(&raw[at + 4..]);
    Ok(result)
}

/// Resolve the effective `OutgoingSecurityPlan` for a draft from SQLite.
pub(crate) fn resolve_draft_security_plan(
    conn: &rusqlite::Connection,
    account_id: i64,
    draft_id: i64,
) -> Result<OutgoingSecurityPlan> {
    use rusqlite::OptionalExtension;
    let config =
        repo::accounts::get_config(conn, account_id)?.ok_or_else(|| error("Account not found"))?;
    let draft_from: Option<String> = conn
        .query_row(
            "SELECT from_addr FROM messages WHERE id = ?1",
            [draft_id],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let sender = draft_from
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(config.email);

    // 1. Pinned queue-time policy on the pending send action always wins.
    let payload: Option<String> = conn
        .query_row(
            "SELECT payload FROM pending_actions
             WHERE message_id = ?1 AND kind = 'send' AND state IN ('pending', 'inflight')
             ORDER BY id DESC LIMIT 1",
            [draft_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(payload) = payload {
        let payload: serde_json::Value = serde_json::from_str(&payload)?;
        if let Some(value) = payload.get("mailSecurity") {
            return OutgoingSecurityPlan::from_payload_value(value, &sender);
        }
    }

    // 2. Per-draft overrides stored in drafts_meta + per-identity defaults.
    let overrides: Option<(Option<String>, Option<i64>, Option<i64>)> = conn
        .query_row(
            "SELECT security_protocol, security_sign, security_encrypt
             FROM drafts_meta WHERE message_id = ?1",
            [draft_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let (proto_ov, sign_ov, enc_ov) = match overrides {
        Some((p, s, e)) => (
            p.as_deref().map(SecurityProtocol::parse),
            s.map(|v| v != 0),
            e.map(|v| v != 0),
        ),
        None => (None, None, None),
    };

    Ok(OutgoingSecurityPlan::from_identity(
        &sender,
        &config.settings.security,
        proto_ov,
        sign_ov,
        enc_ov,
    ))
}

/// Every transport calls this immediately before uploading MIME. Queue-time
/// policy survives setting changes and application restarts without downgrade.
/// Returns `ProtectedOutgoing` with `primary_raw` (for `To + Cc` and `Sent`)
/// and independent per-Bcc envelopes when S/MIME encryption is active.
#[allow(clippy::too_many_arguments)]
pub async fn protect_draft(
    db: &Db,
    paths: &Paths,
    credentials: crate::accounts::credentials::CredentialStoreHandle,
    account_id: i64,
    draft_id: i64,
    raw: Vec<u8>,
    to_cc: Vec<Address>,
    bcc: Vec<Address>,
) -> Result<ProtectedOutgoing> {
    let plan = db
        .read(move |conn| resolve_draft_security_plan(conn, account_id, draft_id))
        .await?;
    if !plan.enabled() {
        return Ok(ProtectedOutgoing::plain(raw));
    }
    match plan.protocol {
        SecurityProtocol::None => Ok(ProtectedOutgoing::plain(raw)),
        SecurityProtocol::OpenPgp => {
            let mut all_recipients = to_cc;
            all_recipients.extend(bcc);
            let legacy_policy = plan.to_legacy_openpgp_policy();
            let protected = Gpg::default()
                .protect(&raw, &legacy_policy, &plan.sender_email, &all_recipients)
                .await?;
            Ok(ProtectedOutgoing::plain(protected))
        }
        SecurityProtocol::Smime => {
            let paths = paths.clone();
            let now_secs = chrono::Utc::now().timestamp();
            db.read(move |conn| {
                BuiltinSmimeBackend.protect(
                    conn,
                    &paths,
                    credentials.as_ref(),
                    &raw,
                    &plan,
                    &to_cc,
                    &bcc,
                    true,
                    now_secs,
                )
            })
            .await
        }
    }
}

pub(crate) async fn preflight_outgoing_plan(
    db: &Db,
    paths: &Paths,
    credentials: crate::accounts::credentials::CredentialStoreHandle,
    plan: &OutgoingSecurityPlan,
    recipients: &[Address],
) -> Result<()> {
    if !plan.enabled() {
        return Ok(());
    }
    match plan.protocol {
        SecurityProtocol::None => Ok(()),
        SecurityProtocol::OpenPgp => {
            let legacy = plan.to_legacy_openpgp_policy();
            Gpg::default()
                .preflight(&legacy, &plan.sender_email, recipients)
                .await
        }
        SecurityProtocol::Smime => {
            let paths = paths.clone();
            let plan = plan.clone();
            let recipients = recipients.to_vec();
            let now_secs = chrono::Utc::now().timestamp();
            db.read(move |conn| {
                BuiltinSmimeBackend.preflight(
                    conn,
                    &paths,
                    credentials.as_ref(),
                    &plan,
                    &recipients,
                    true,
                    now_secs,
                )
            })
            .await
        }
    }
}

impl Core {
    pub async fn set_mail_security(&self, account_id: i64, mut policy: MailSecurity) -> Result<()> {
        policy.validate()?;
        let config = self
            .db
            .read(move |conn| repo::accounts::get_config(conn, account_id))
            .await?
            .ok_or_else(|| error("Account not found"))?;

        // Preflight legacy top-level OpenPGP settings if active and not overridden.
        if (policy.sign_by_default || policy.require_encryption)
            && !policy
                .identities
                .contains_key(&config.email.to_ascii_lowercase())
        {
            Gpg::default()
                .preflight(&policy, &config.email, &[])
                .await?;
        }

        // Preflight every configured per-sender-identity policy.
        for (sender_email, identity) in &policy.identities {
            if !identity.enabled() {
                continue;
            }
            let plan = OutgoingSecurityPlan::from_identity(
                sender_email,
                &policy,
                Some(identity.protocol),
                Some(identity.sign_by_default()),
                Some(identity.require_encryption()),
            );
            preflight_outgoing_plan(
                &self.db,
                &self.paths,
                self.credentials.clone(),
                &plan,
                &[],
            )
            .await?;
        }

        self.db
            .write(move |conn| {
                let mut config = repo::accounts::get_config(conn, account_id)?
                    .ok_or_else(|| error("Account not found"))?;
                config.settings.security = policy;
                repo::accounts::set_settings(conn, account_id, &config.settings)?;
                Ok(())
            })
            .await
    }

    /// Unified S/MIME and OpenPGP message inspection, verification, and
    /// decryption. Plaintext and attachments remain strictly in memory.
    pub async fn open_protected_message(
        &self,
        message_id: i64,
        allow_interactive_decrypt: bool,
    ) -> Result<OpenedMessage> {
        let (detail, path, expected_pgp_fpr) = self
            .db
            .read(move |conn| {
                let detail = repo::messages::detail(conn, message_id)?;
                let path = repo::messages::get_row(conn, message_id)?.and_then(|r| r.raw_path);
                let config = repo::accounts::get_config(conn, detail.account_id)?
                    .ok_or_else(|| error("Account not found"))?;
                let expected = config
                    .settings
                    .security
                    .recipient_keys
                    .get(&detail.from.email.to_lowercase())
                    .cloned();
                Ok((detail, path, expected))
            })
            .await?;

        let raw = if let Some(path) = path {
            self.read_original(
                detail.account_id,
                message_id,
                &path,
                MAX_CRYPTO_BYTES,
                "protected message",
            )
            .await?
        } else if let Ok(bytes) = self.ensure_original_cached(message_id).await {
            bytes
        } else if let Some(attachment) = detail.attachments.iter().find(|a| {
            a.filename.as_deref().is_some_and(|n| {
                n.eq_ignore_ascii_case("encrypted.asc") || n.eq_ignore_ascii_case("smime.p7m")
            })
        }) {
            let path = self.get_attachment(attachment.id).await?;
            crate::file_io::read(path, MAX_CRYPTO_BYTES, "encrypted payload").await?
        } else {
            return Err(error(
                "Original MIME is unavailable for this message. Download the original .eml and open it from Security settings.",
            ));
        };

        self.open_protected_raw_internal(
            Some(message_id),
            &raw,
            Some(&detail.from.email),
            expected_pgp_fpr.as_deref(),
            allow_interactive_decrypt,
        )
        .await
    }

    /// Protect an outgoing draft according to its pinned or resolved security policy.
    pub async fn protect_draft(
        &self,
        account_id: i64,
        draft_id: i64,
        raw: Vec<u8>,
        to_cc: Vec<Address>,
        bcc: Vec<Address>,
    ) -> Result<ProtectedOutgoing> {
        protect_draft(
            &self.db,
            &self.paths,
            self.credentials.clone(),
            account_id,
            draft_id,
            raw,
            to_cc,
            bcc,
        )
        .await
    }

    /// Backwards-compatible entry point opening either OpenPGP or S/MIME messages.
    pub async fn open_openpgp_message(&self, message_id: i64) -> Result<OpenedMessage> {
        self.open_protected_message(message_id, true).await
    }

    /// Open a standalone `.eml` file (S/MIME or OpenPGP) from disk/document picker.
    pub async fn open_protected_raw(
        &self,
        account_id: Option<i64>,
        raw: &[u8],
        allow_interactive_decrypt: bool,
    ) -> Result<OpenedMessage> {
        let parsed_from = mail_parser::MessageParser::default()
            .parse(raw)
            .and_then(|m| {
                m.from()
                    .and_then(|a| a.first())
                    .and_then(|a| a.address())
                    .map(str::to_owned)
            });
        let expected_pgp_fpr = if let (Some(aid), Some(from)) = (account_id, parsed_from.as_deref())
        {
            let from_lower = from.to_ascii_lowercase();
            self.db
                .read(move |conn| {
                    Ok(repo::accounts::get_config(conn, aid)?
                        .and_then(|c| c.settings.security.recipient_keys.get(&from_lower).cloned()))
                })
                .await?
        } else {
            None
        };
        self.open_protected_raw_internal(
            None,
            raw,
            parsed_from.as_deref(),
            expected_pgp_fpr.as_deref(),
            allow_interactive_decrypt,
        )
        .await
    }

    async fn open_protected_raw_internal(
        &self,
        source_message_id: Option<i64>,
        raw: &[u8],
        expected_from: Option<&str>,
        expected_pgp_fpr: Option<&str>,
        allow_interactive_decrypt: bool,
    ) -> Result<OpenedMessage> {
        if smime::detect_smime_root(raw).is_some() {
            let paths = self.paths.clone();
            let credentials = self.credentials.clone();
            let raw_owned = raw.to_vec();
            let from_owned = expected_from.map(str::to_owned);
            let now_secs = chrono::Utc::now().timestamp();
            // Auto-collection writes verified signer certs to SQLite, so use `db.write`.
            return self
                .db
                .write(move |conn| {
                    BuiltinSmimeBackend.open_message(
                        conn,
                        &paths,
                        credentials.as_ref(),
                        &raw_owned,
                        from_owned.as_deref(),
                        source_message_id,
                        true, // S/MIME auto-decrypts silently when vault key is available
                        true,
                        now_secs,
                    )
                })
                .await;
        }
        if openpgp::detect_openpgp_root(raw).is_some() {
            return Gpg::default()
                .open_message_with_options(raw, expected_pgp_fpr, allow_interactive_decrypt)
                .await;
        }
        Err(error("No S/MIME or OpenPGP cryptographic content found"))
    }

    /// Check whether a stored message carries S/MIME or OpenPGP protection
    /// using cached MIME or attachment metadata (fast, non-networked).
    pub async fn message_crypto_hint(&self, message_id: i64) -> Result<Option<SecurityProtocol>> {
        let (detail, raw_path) = self
            .db
            .read(move |conn| {
                let detail = repo::messages::detail(conn, message_id)?;
                let raw_path = repo::messages::get_row(conn, message_id)?.and_then(|r| r.raw_path);
                Ok((detail, raw_path))
            })
            .await?;

        // Check attachment metadata first (cheap).
        for att in &detail.attachments {
            let mime = att
                .mime_type
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let name = att.filename.as_deref().unwrap_or_default();
            if mime.starts_with("application/pkcs7-")
                || mime.starts_with("application/x-pkcs7-")
                || name.eq_ignore_ascii_case("smime.p7s")
                || name.eq_ignore_ascii_case("smime.p7m")
            {
                return Ok(Some(SecurityProtocol::Smime));
            }
            if mime.starts_with("application/pgp-")
                || name.eq_ignore_ascii_case("signature.asc")
                || name.eq_ignore_ascii_case("encrypted.asc")
            {
                return Ok(Some(SecurityProtocol::OpenPgp));
            }
        }
        if detail
            .text_body
            .as_deref()
            .is_some_and(|b| b.contains("-----BEGIN PGP MESSAGE-----"))
        {
            return Ok(Some(SecurityProtocol::OpenPgp));
        }
        if let Some(path) = raw_path
            && let Ok(raw) = self
                .read_original(
                    detail.account_id,
                    message_id,
                    &path,
                    MAX_CRYPTO_BYTES,
                    "message crypto hint",
                )
                .await
        {
            if smime::detect_smime_root(&raw).is_some() {
                return Ok(Some(SecurityProtocol::Smime));
            }
            if openpgp::detect_openpgp_root(&raw).is_some() {
                return Ok(Some(SecurityProtocol::OpenPgp));
            }
        }
        Ok(None)
    }

    // -----------------------------------------------------------------------
    // S/MIME Certificate Management APIs
    // -----------------------------------------------------------------------

    pub async fn import_smime_pkcs12(
        &self,
        raw: Vec<u8>,
        password: String,
    ) -> Result<SmimeImportSummary> {
        let paths = self.paths.clone();
        let credentials = self.credentials.clone();
        let now_secs = chrono::Utc::now().timestamp();
        let mut pw = zeroize::Zeroizing::new(password);
        self.db
            .write(move |conn| {
                let res = smime::import_pkcs12(
                    conn,
                    &paths,
                    credentials.as_ref(),
                    &raw,
                    &pw,
                    now_secs,
                );
                zeroize::Zeroize::zeroize(&mut *pw);
                res
            })
            .await
    }

    pub async fn import_smime_certificates(
        &self,
        raw: Vec<u8>,
        as_trusted_ca: bool,
    ) -> Result<SmimeImportSummary> {
        let now_secs = chrono::Utc::now().timestamp();
        self.db
            .write(move |conn| smime::import_public_certificates(conn, &raw, as_trusted_ca, now_secs))
            .await
    }

    pub async fn list_smime_certificates(&self) -> Result<Vec<SmimeCertificateInfo>> {
        let now_secs = chrono::Utc::now().timestamp();
        self.db
            .read(move |conn| smime::store::list_certificates(conn, now_secs))
            .await
    }

    pub async fn set_smime_certificate_trust(
        &self,
        cert_id: i64,
        state: CertificateTrustState,
    ) -> Result<()> {
        self.db
            .write(move |conn| smime::store::set_trust_state(conn, cert_id, state))
            .await
    }

    pub async fn delete_smime_certificate(&self, cert_id: i64) -> Result<()> {
        let fpr = self
            .db
            .write(move |conn| smime::store::delete_certificate(conn, cert_id))
            .await?;
        if let Some(fpr) = fpr {
            let paths = self.paths.clone();
            let credentials = self.credentials.clone();
            tokio::task::spawn_blocking(move || {
                smime::store::vault_delete_key(&paths, credentials.as_ref(), &fpr)
            })
            .await
            .map_err(|e| CoreError::Other(e.to_string()))??;
        }
        Ok(())
    }

    /// Evaluate live composer readiness for S/MIME or OpenPGP across sender and recipients.
    pub async fn check_compose_security_readiness(
        &self,
        account_id: i64,
        sender_email: String,
        protocol: SecurityProtocol,
        sign: bool,
        encrypt: bool,
        recipients: Vec<Address>,
    ) -> Result<ComposeSecurityReadiness> {
        let config = self
            .db
            .read(move |conn| repo::accounts::get_config(conn, account_id))
            .await?
            .ok_or_else(|| error("Account not found"))?;
        let plan = OutgoingSecurityPlan::from_identity(
            &sender_email,
            &config.settings.security,
            Some(protocol),
            Some(sign),
            Some(encrypt),
        );
        if !plan.enabled() {
            return Ok(ComposeSecurityReadiness {
                protocol,
                sign,
                encrypt,
                sender_ready: true,
                sender_detail: String::new(),
                recipients: Vec::new(),
                can_send: true,
            });
        }
        match plan.protocol {
            SecurityProtocol::None => Ok(ComposeSecurityReadiness {
                protocol: SecurityProtocol::None,
                sign: false,
                encrypt: false,
                sender_ready: true,
                sender_detail: String::new(),
                recipients: Vec::new(),
                can_send: true,
            }),
            SecurityProtocol::Smime => {
                let paths = self.paths.clone();
                let credentials = self.credentials.clone();
                let now_secs = chrono::Utc::now().timestamp();
                self.db
                    .read(move |conn| {
                        smime::check_smime_readiness(
                            conn,
                            &paths,
                            credentials.as_ref(),
                            &plan,
                            &recipients,
                            true,
                            now_secs,
                        )
                    })
                    .await
            }
            SecurityProtocol::OpenPgp => {
                let gpg = Gpg::default();
                let legacy = plan.to_legacy_openpgp_policy();
                let mut sender_ready = true;
                let mut sender_detail = String::new();
                if cfg!(mobile) {
                    sender_ready = false;
                    sender_detail = "OpenPGP requires desktop GnuPG".into();
                } else {
                    if plan.sign
                        && let Err(e) = gpg
                            .check_key(&legacy.signing_fingerprint, &plan.sender_email, true, 'S')
                            .await
                    {
                        sender_ready = false;
                        sender_detail = e.to_string();
                    }
                    if sender_ready
                        && plan.encrypt
                        && let Err(e) = gpg
                            .check_key(&legacy.signing_fingerprint, &plan.sender_email, true, 'E')
                            .await
                    {
                        sender_ready = false;
                        sender_detail = e.to_string();
                    }
                }
                let mut recipient_statuses = Vec::new();
                let mut seen = std::collections::HashSet::new();
                for r in recipients {
                    let email = r.email.trim().to_ascii_lowercase();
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
                            detail: sender_detail.clone(),
                        });
                        continue;
                    }
                    match legacy.recipient_keys.get(&email) {
                        Some(fpr) if !cfg!(mobile) => {
                            match gpg.check_key(fpr, &email, false, 'E').await {
                                Ok(()) => recipient_statuses.push(RecipientSecurityReadiness {
                                    email,
                                    ready: true,
                                    detail: "Verified OpenPGP key found".into(),
                                }),
                                Err(e) => recipient_statuses.push(RecipientSecurityReadiness {
                                    email,
                                    ready: false,
                                    detail: e.to_string(),
                                }),
                            }
                        }
                        Some(_) => recipient_statuses.push(RecipientSecurityReadiness {
                            email,
                            ready: false,
                            detail: "OpenPGP requires desktop GnuPG".into(),
                        }),
                        None => recipient_statuses.push(RecipientSecurityReadiness {
                            email,
                            ready: false,
                            detail: "Missing verified OpenPGP key".into(),
                        }),
                    }
                }
                let can_send = sender_ready && recipient_statuses.iter().all(|r| r.ready);
                Ok(ComposeSecurityReadiness {
                    protocol: SecurityProtocol::OpenPgp,
                    sign: plan.sign,
                    encrypt: plan.encrypt,
                    sender_ready,
                    sender_detail,
                    recipients: recipient_statuses,
                    can_send,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openpgp::{
        authenticated_decryption, partial_recipient_decryption, valid_signature, validate_listing,
    };
    use std::collections::BTreeMap;
    use types::normalize_openpgp_fingerprint;

    const ANONYMOUS_DECRYPTION: &str = "\
[GNUPG:] NO_SECKEY 0000000000000000
[GNUPG:] BEGIN_DECRYPTION
[GNUPG:] DECRYPTION_INFO 2 9 0
[GNUPG:] DECRYPTION_OKAY
[GNUPG:] GOODMDC
[GNUPG:] END_DECRYPTION
";

    #[test]
    fn accepts_authenticated_anonymous_recipient_despite_generic_exit_failure() {
        assert!(partial_recipient_decryption(ANONYMOUS_DECRYPTION));
        let ubuntu = format!("{ANONYMOUS_DECRYPTION}[GNUPG:] FAILURE gpg-exit 33554433\n");
        assert!(partial_recipient_decryption(&ubuntu));
        assert!(partial_recipient_decryption(
            &ubuntu.replace("DECRYPTION_INFO 2 9 0", "DECRYPTION_INFO 0 9 2")
        ));
    }

    #[test]
    fn anonymous_recipient_fallback_rejects_incomplete_or_failed_decryption() {
        for tag in [
            "NO_SECKEY 0000000000000000",
            "BEGIN_DECRYPTION",
            "DECRYPTION_OKAY",
            "GOODMDC",
            "END_DECRYPTION",
        ] {
            let incomplete = ANONYMOUS_DECRYPTION.replace(&format!("[GNUPG:] {tag}\n"), "");
            assert!(
                !partial_recipient_decryption(&format!(
                    "{incomplete}[GNUPG:] FAILURE gpg-exit 33554433\n"
                )),
                "{tag}"
            );
        }
        for failure in [
            "ERROR pkdecrypt_failed 33554449",
            "FAILURE decrypt 33554433",
            "FAILURE gpg-exit 33554449",
            "FAILURE gpg-exit",
            "BADMDC",
            "DECRYPTION_FAILED",
            "BADARMOR",
            "NODATA 3",
            "UNEXPECTED 0",
            "BADSIG key uid",
            "ERRSIG key 22 8 00 0 9",
            "EXPKEYSIG key uid",
            "REVKEYSIG key uid",
            "EXPSIG key uid",
        ] {
            let status = format!(
                "{ANONYMOUS_DECRYPTION}[GNUPG:] {failure}\n[GNUPG:] FAILURE gpg-exit 33554433\n"
            );
            assert!(!partial_recipient_decryption(&status), "{failure}");
        }
        assert!(!partial_recipient_decryption(
            &ANONYMOUS_DECRYPTION.repeat(2)
        ));
        assert!(!partial_recipient_decryption(&format!(
            "[GNUPG:] FAILURE gpg-exit 33554433\n{ANONYMOUS_DECRYPTION}"
        )));
    }

    #[test]
    fn validates_fingerprints_and_bcc_folding() {
        assert!(!authenticated_decryption(
            "[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] END_DECRYPTION\n"
        ));
        assert!(!authenticated_decryption(
            "[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] GOODMDC\n[GNUPG:] END_DECRYPTION\n[GNUPG:] BADMDC\n"
        ));
        assert!(normalize_openpgp_fingerprint("DEADBEEF", false).is_err());
        assert!(normalize_openpgp_fingerprint(&"a".repeat(40), false).is_ok());
        assert!(normalize_openpgp_fingerprint(&format!("--{}", "a".repeat(38)), false).is_err());
        let raw = b"From: a@example.org\r\nBcc: hidden@example.org,\r\n another@example.org\r\nSubject: x\r\nContent-Type: text/plain\r\n\r\nBcc: body text stays\r\n";
        let stripped = String::from_utf8(without_bcc(raw).unwrap()).unwrap();
        assert!(!stripped.contains("hidden@example.org"));
        assert!(!stripped.contains("another@example.org"));
        assert!(stripped.contains("Bcc: body text stays"));
        let (header, entity) = split_entity(raw).unwrap();
        assert!(!String::from_utf8_lossy(&header).contains("Content-Type"));
        assert!(entity.starts_with(b"Content-Type: text/plain\r\n\r\n"));
    }

    #[test]
    fn smtp_borrows_mime_without_bcc_and_strips_bcc_when_present() {
        let plain = b"From: a@example.org\r\nSubject: x\r\n\r\nBody\r\n";
        assert!(matches!(
            without_bcc_for_delivery(plain).unwrap(),
            std::borrow::Cow::Borrowed(_)
        ));
        let hidden = b"From: a@example.org\r\nBcc: hidden@example.org\r\n\r\nBody\r\n";
        let stripped = without_bcc_for_delivery(hidden).unwrap();
        assert!(matches!(&stripped, std::borrow::Cow::Owned(_)));
        assert!(!stripped.windows(4).any(|window| window == b"Bcc:"));
    }

    #[test]
    fn rejects_revoked_expired_wrong_identity_and_untrusted_bindings() {
        let fpr = "A".repeat(40);
        let listing = format!(
            "pub:u:255:22:KEY:0:0::u:::scESC:\nfpr:::::::::{fpr}:\nuid:u::::::::Alice <alice@example.org>:\n"
        );
        assert!(validate_listing(&listing, &fpr, "alice@example.org", 'E').is_ok());
        assert!(validate_listing(&listing, &fpr, "mallory@example.org", 'E').is_err());
        assert!(
            validate_listing(
                &listing.replace("pub:u", "pub:r"),
                &fpr,
                "alice@example.org",
                'E'
            )
            .is_err()
        );
        assert!(
            validate_listing(
                &listing.replace(":KEY:0:0:", ":KEY:0:1:"),
                &fpr,
                "alice@example.org",
                'E'
            )
            .is_err()
        );
        assert!(
            valid_signature(&format!(
                "[GNUPG:] REVKEYSIG key uid\n[GNUPG:] VALIDSIG {fpr} 0 0 0 0 0 0 0 0 {fpr}\n"
            ))
            .is_none()
        );
    }

    #[test]
    fn legacy_account_security_json_deserializes_with_per_identity_fallback() {
        let legacy_json = serde_json::json!({
            "signingFingerprint": "A".repeat(40),
            "signByDefault": true,
            "requireEncryption": true,
            "recipientKeys": {
                "bob@example.org": "B".repeat(40)
            }
        });
        let security: MailSecurity = serde_json::from_value(legacy_json.clone()).unwrap();
        let resolved = security.for_identity("alice@example.org");
        assert_eq!(resolved.protocol, SecurityProtocol::OpenPgp);
        assert!(resolved.openpgp.sign_by_default);
        assert!(resolved.openpgp.require_encryption);
        assert_eq!(resolved.openpgp.signing_fingerprint, "A".repeat(40));

        // Queue payload backwards compatibility
        let plan =
            OutgoingSecurityPlan::from_payload_value(&legacy_json, "alice@example.org").unwrap();
        assert_eq!(plan.protocol, SecurityProtocol::OpenPgp);
        assert!(plan.sign);
        assert!(plan.encrypt);
        assert_eq!(plan.openpgp_signing_fingerprint, "A".repeat(40));
        assert_eq!(
            plan.openpgp_recipient_keys.get("bob@example.org").map(String::as_str),
            Some("B".repeat(40).as_str())
        );

        // Per-identity override wins over legacy top-level
        let mut with_id = security;
        with_id.identities.insert(
            "work@corp.example".into(),
            IdentitySecurity {
                protocol: SecurityProtocol::Smime,
                openpgp: OpenPgpIdentityPolicy::default(),
                smime: SmimeIdentityPolicy {
                    signing_cert_fingerprint: "C".repeat(64),
                    encryption_cert_fingerprint: Some("D".repeat(64)),
                    sign_by_default: true,
                    require_encryption: false,
                },
            },
        );
        let corp = with_id.for_identity("WORK@corp.example");
        assert_eq!(corp.protocol, SecurityProtocol::Smime);
        assert!(corp.smime.sign_by_default);
        assert!(!corp.smime.require_encryption);
        assert_eq!(corp.smime.signing_cert_fingerprint, "C".repeat(64));
        assert_eq!(corp.smime.effective_encryption_cert(), "D".repeat(64));
        let _ = BTreeMap::<String, String>::new();
    }
}
