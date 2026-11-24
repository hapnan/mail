//! OpenPGP/MIME via the installed GnuPG 2.x engine. Private keys and passphrases
//! stay with gpg-agent; account settings contain only public fingerprints.

use super::smime::{build_security_summary, extract_in_memory_content};
use super::types::{
    CertificateTrustState, EncryptionState, MAX_CRYPTO_BYTES, MailSecurity, MessageSecurityStatus,
    OpenedMessage, SecurityProtocol, SignatureState, SignerIdentity,
    normalize_openpgp_fingerprint,
};
use super::{multipart, split_entity};
use crate::error::{CoreError, Result};
use crate::models::Address;
use mail_parser::MimeHeaders;
use std::{path::PathBuf, process::Stdio, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_STATUS_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenPgpRootKind {
    Signed,
    Encrypted,
}

/// Detect whether raw RFC 5322 bytes carry an OpenPGP/MIME root envelope or
/// ASCII-armored PGP message without invoking `gpg`.
pub(crate) fn detect_openpgp_root(raw: &[u8]) -> Option<OpenPgpRootKind> {
    if raw.starts_with(b"-----BEGIN PGP MESSAGE-----") {
        return Some(OpenPgpRootKind::Encrypted);
    }
    let parsed = mail_parser::MessageParser::default().parse(raw)?;
    let root = parsed.parts.first()?;
    let ct = root.content_type()?;
    let kind = ct.subtype().unwrap_or_default();
    let protocol = ct.attribute("protocol").unwrap_or_default();
    if kind.eq_ignore_ascii_case("encrypted")
        && protocol.eq_ignore_ascii_case("application/pgp-encrypted")
    {
        return Some(OpenPgpRootKind::Encrypted);
    }
    if kind.eq_ignore_ascii_case("signed")
        && protocol.eq_ignore_ascii_case("application/pgp-signature")
    {
        return Some(OpenPgpRootKind::Signed);
    }
    None
}

fn error(message: &str) -> CoreError {
    CoreError::Other(format!("OpenPGP: {message}"))
}

#[derive(Clone, Default)]
pub struct Gpg {
    // Test engines use isolated keyrings. Production uses the user's GnuPG home.
    pub(crate) home: Option<PathBuf>,
}

impl Gpg {
    async fn run(&self, args: &[String], input: Option<&[u8]>) -> Result<(Vec<u8>, String)> {
        if cfg!(mobile) {
            return Err(error("OpenPGP requires desktop GnuPG"));
        }
        if input.is_some_and(|data| data.len() > MAX_CRYPTO_BYTES) {
            return Err(error("Message exceeds the 100 MiB OpenPGP limit"));
        }
        let status_file = tempfile::NamedTempFile::new()?;
        let mut cmd = tokio::process::Command::new("gpg");
        cmd.args([
            "--no-options",
            "--batch",
            "--yes",
            "--no-auto-key-retrieve",
            "--auto-key-locate",
            "clear",
            "--status-file",
        ]);
        cmd.arg(status_file.path());
        if let Some(home) = &self.home {
            cmd.arg("--homedir").arg(home);
        }
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|_| error("Install GnuPG 2.x and make gpg available on PATH"))?;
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
            let status = async {
                let mut data = Vec::new();
                stderr.take(1024 * 1024).read_to_end(&mut data).await?;
                Ok::<_, std::io::Error>(data)
            };
            let (_, data, _diagnostics) = tokio::try_join!(write, read, status)?;
            if data.len() > MAX_CRYPTO_BYTES {
                return Err(error("OpenPGP output exceeds the size limit"));
            }
            let exit = child.wait().await?;
            let mut status_bytes = Vec::new();
            tokio::fs::File::open(status_file.path())
                .await?
                .take((MAX_STATUS_BYTES + 1) as u64)
                .read_to_end(&mut status_bytes)
                .await?;
            if status_bytes.len() > MAX_STATUS_BYTES {
                return Err(error("GnuPG status exceeds the size limit"));
            }
            let status = String::from_utf8_lossy(&status_bytes).into_owned();
            // Expired/revoked signatures can accompany a successful GnuPG
            // exit. Never downgrade a failed signature to unsigned plaintext.
            if invalid_signature(&status) {
                return Err(error(
                    "The digital signature is invalid, expired, or revoked",
                ));
            }
            let partial_recipient_success = exit.code() == Some(2)
                && args.iter().any(|arg| arg == "--decrypt")
                && partial_recipient_decryption(&status);
            if !exit.success() && !partial_recipient_success {
                // Do not expose arbitrary GPG diagnostics (UIDs, filenames, user data).
                return Err(error(if status.contains("NO_SECKEY") {
                    "The private key is unavailable"
                } else if status.contains("NO_PUBKEY") {
                    "The sender's public key is unavailable"
                } else if status.contains("BAD_PASSPHRASE") || status.contains("MISSING_PASSPHRASE")
                {
                    "Unlock the private key using GnuPG's pinentry"
                } else {
                    "GnuPG could not complete the operation. Check key validity and unlock the private key using pinentry"
                }));
            }
            Ok((data, status))
        };
        tokio::time::timeout(Duration::from_secs(120), task)
            .await
            .map_err(|_| error("GnuPG timed out; no message was sent"))?
    }

    /// GnuPG chooses its supported default key algorithms. Its pinentry asks
    /// for the new passphrase; no secret enters our process or settings.
    pub async fn generate_key(&self, email: &str) -> Result<String> {
        if email.parse::<lettre::Address>().is_err() || email.starts_with('-') {
            return Err(error("Choose a valid account email address"));
        }
        let (_, status) = self
            .run(
                &[
                    "--pinentry-mode".into(),
                    "ask".into(),
                    "--quick-generate-key".into(),
                    email.to_owned(),
                    "default".into(),
                    "default".into(),
                    "2y".into(),
                ],
                None,
            )
            .await?;
        let key = status
            .lines()
            .find_map(|s| s.strip_prefix("[GNUPG:] KEY_CREATED "))
            .and_then(|s| s.split_whitespace().nth(1))
            .ok_or_else(|| error("GnuPG did not confirm key creation"))?;
        normalize_openpgp_fingerprint(key, false)
    }

    pub async fn list_keys(&self, secret: bool) -> Result<String> {
        let (data, _) = self
            .run(
                &[
                    "--with-colons".into(),
                    "--fixed-list-mode".into(),
                    if secret {
                        "--list-secret-keys"
                    } else {
                        "--list-keys"
                    }
                    .into(),
                ],
                None,
            )
            .await?;
        Ok(String::from_utf8_lossy(&data).into_owned())
    }

    pub async fn import_key(&self, data: &[u8]) -> Result<()> {
        if data.len() > 1024 * 1024 {
            return Err(error("Key files must be smaller than 1 MiB"));
        }
        self.run(&["--import".into()], Some(data)).await?;
        Ok(())
    }

    pub async fn export_public_key(&self, key: &str) -> Result<Vec<u8>> {
        let key = normalize_openpgp_fingerprint(key, false)?;
        let (data, _) = self
            .run(&["--armor".into(), "--export".into(), key], None)
            .await?;
        if data.is_empty() {
            return Err(error("Public key not found"));
        }
        Ok(data)
    }

    /// Validate exact primary fingerprints, non-expired/revoked keys, UID email
    /// binding, and usable signing/encryption capability. GPG chooses subkeys.
    pub(crate) async fn check_key(
        &self,
        key: &str,
        email: &str,
        secret: bool,
        capability: char,
    ) -> Result<()> {
        let key = normalize_openpgp_fingerprint(key, false)?;
        let (data, _) = self
            .run(
                &[
                    "--with-colons".into(),
                    "--fixed-list-mode".into(),
                    if secret {
                        "--list-secret-keys"
                    } else {
                        "--list-keys"
                    }
                    .into(),
                    key.clone(),
                ],
                None,
            )
            .await?;
        let listing = String::from_utf8_lossy(&data);
        validate_listing(&listing, &key, email, capability)
    }

    pub async fn preflight(
        &self,
        policy: &MailSecurity,
        sender: &str,
        recipients: &[Address],
    ) -> Result<()> {
        let mut checked = policy.clone();
        checked.validate()?;
        if !checked.sign_by_default && !checked.require_encryption {
            return Ok(());
        }
        if checked.sign_by_default {
            self.check_key(&checked.signing_fingerprint, sender, true, 'S')
                .await?;
        }
        if checked.require_encryption {
            self.check_key(&checked.signing_fingerprint, sender, true, 'E')
                .await?;
            for recipient in recipients {
                if recipient.email.eq_ignore_ascii_case(sender) {
                    continue;
                }
                let key = checked
                    .recipient_keys
                    .get(&recipient.email.to_lowercase())
                    .ok_or_else(|| {
                        error(&format!(
                            "Verify a public key for {} before sending. Encryption is required",
                            recipient.email
                        ))
                    })?;
                self.check_key(key, &recipient.email, false, 'E').await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn protect(
        &self,
        raw: &[u8],
        policy: &MailSecurity,
        sender: &str,
        recipients: &[Address],
    ) -> Result<Vec<u8>> {
        if !policy.sign_by_default && !policy.require_encryption {
            return Ok(raw.to_vec());
        }
        let mut normalized = policy.clone();
        normalized.validate()?;
        let policy = &normalized;
        self.preflight(policy, sender, recipients).await?;
        let (headers, mut entity) = split_entity(raw)?;
        if policy.sign_by_default {
            let (signature, status) = self
                .run(
                    &[
                        "--armor".into(),
                        "--digest-algo".into(),
                        "SHA256".into(),
                        "--local-user".into(),
                        policy.signing_fingerprint.clone(),
                        "--detach-sign".into(),
                    ],
                    Some(&entity),
                )
                .await?;
            if !status.contains("[GNUPG:] SIG_CREATED ") {
                return Err(error("GnuPG did not confirm the signature"));
            }
            entity = multipart(
                "signed",
                "application/pgp-signature",
                Some("pgp-sha256"),
                &entity,
                &format!(
                    "Content-Type: application/pgp-signature; name=\"signature.asc\"\r\nContent-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n{}",
                    String::from_utf8_lossy(&signature)
                )
                .into_bytes(),
            );
        }
        if policy.require_encryption {
            // Trust is explicit in our email/fingerprint bindings, never inferred
            // from a matching UID. Hidden recipients prevent Bcc key-id leaks.
            let mut args = vec![
                "--armor".into(),
                "--trust-model".into(),
                "always".into(),
                "--throw-keyids".into(),
                "--recipient".into(),
                policy.signing_fingerprint.clone(),
            ];
            for recipient in recipients {
                if let Some(key) = policy.recipient_keys.get(&recipient.email.to_lowercase()) {
                    args.extend(["--recipient".into(), key.clone()]);
                }
            }
            args.push("--encrypt".into());
            let (ciphertext, status) = self.run(&args, Some(&entity)).await?;
            if !status.contains("[GNUPG:] END_ENCRYPTION") {
                return Err(error("GnuPG did not confirm encryption"));
            }
            entity = multipart(
                "encrypted",
                "application/pgp-encrypted",
                None,
                b"Content-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n",
                &format!(
                    "Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\nContent-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n{}",
                    String::from_utf8_lossy(&ciphertext)
                )
                .into_bytes(),
            );
        }
        Ok([headers, entity].concat())
    }

    pub async fn open_message(
        &self,
        raw: &[u8],
        expected_fingerprint: Option<&str>,
    ) -> Result<OpenedMessage> {
        self.open_message_with_options(raw, expected_fingerprint, true)
            .await
    }

    /// Open an OpenPGP/MIME message. When `allow_interactive_decrypt` is `false`
    /// (automatic background check on message open), verifies clearsigned mail
    /// with `--pinentry-mode cancel` and reports encrypted mail as locked so
    /// GnuPG never pops an unsolicited `pinentry` dialog.
    pub async fn open_message_with_options(
        &self,
        raw: &[u8],
        expected_fingerprint: Option<&str>,
        allow_interactive_decrypt: bool,
    ) -> Result<OpenedMessage> {
        if raw.len() > MAX_CRYPTO_BYTES {
            return Err(error("Message exceeds the 100 MiB OpenPGP limit"));
        }
        let mut entity = raw.to_vec();
        let mut encrypted = false;
        let mut signature = None;
        for _ in 0..8 {
            if entity.starts_with(b"-----BEGIN PGP MESSAGE-----") {
                if !allow_interactive_decrypt {
                    let summary = build_security_summary(
                        SecurityProtocol::OpenPgp,
                        &EncryptionState::Encrypted,
                        &SignatureState::None,
                        None,
                    );
                    return Ok(OpenedMessage {
                        security: MessageSecurityStatus {
                            protocol: SecurityProtocol::OpenPgp,
                            encryption: EncryptionState::Encrypted,
                            signature: SignatureState::None,
                            signer: None,
                            summary: summary.clone(),
                            outer_headers_unauthenticated: true,
                            requires_unlock: true,
                            collected_certs: 0,
                        },
                        text: String::new(),
                        html: None,
                        attachments: Vec::new(),
                        status: summary,
                        mime: Vec::new(),
                    });
                }
                let (data, status) = self.run(&["--decrypt".into()], Some(&entity)).await?;
                if !authenticated_decryption(&status) {
                    return Err(error(
                        "Message integrity could not be verified; legacy unauthenticated encryption is not accepted",
                    ));
                }
                if let Some(fpr) = valid_signature(&status) {
                    signature = Some(fpr);
                }
                encrypted = true;
                entity = data;
                continue;
            }
            let parsed = mail_parser::MessageParser::default()
                .parse(entity.as_slice())
                .ok_or_else(|| error("Malformed OpenPGP MIME message"))?;
            let root = parsed
                .parts
                .first()
                .ok_or_else(|| error("Missing MIME part"))?;
            let kind = root
                .content_type()
                .and_then(|ct| ct.subtype())
                .unwrap_or_default();
            let protocol = root
                .content_type()
                .and_then(|ct| ct.attribute("protocol"))
                .unwrap_or_default();
            if kind.eq_ignore_ascii_case("encrypted")
                && protocol.eq_ignore_ascii_case("application/pgp-encrypted")
            {
                if !allow_interactive_decrypt {
                    let summary = build_security_summary(
                        SecurityProtocol::OpenPgp,
                        &EncryptionState::Encrypted,
                        &SignatureState::None,
                        None,
                    );
                    return Ok(OpenedMessage {
                        security: MessageSecurityStatus {
                            protocol: SecurityProtocol::OpenPgp,
                            encryption: EncryptionState::Encrypted,
                            signature: SignatureState::None,
                            signer: None,
                            summary: summary.clone(),
                            outer_headers_unauthenticated: true,
                            requires_unlock: true,
                            collected_certs: 0,
                        },
                        text: String::new(),
                        html: None,
                        attachments: Vec::new(),
                        status: summary,
                        mime: Vec::new(),
                    });
                }
                let parts = root
                    .sub_parts()
                    .filter(|p| p.len() == 2)
                    .ok_or_else(|| error("Encrypted MIME must have two parts"))?;
                let control = &parsed.parts[parts[0] as usize];
                if !String::from_utf8_lossy(control.contents())
                    .lines()
                    .any(|line| line.trim() == "Version: 1")
                {
                    return Err(error("Unsupported encrypted MIME version"));
                }
                entity = parsed.parts[parts[1] as usize].contents().to_vec();
                continue;
            }
            if kind.eq_ignore_ascii_case("signed")
                && protocol.eq_ignore_ascii_case("application/pgp-signature")
            {
                let parts = root
                    .sub_parts()
                    .filter(|p| p.len() == 2)
                    .ok_or_else(|| error("Signed MIME must have two parts"))?;
                let signed = &parsed.parts[parts[0] as usize];
                let data = &entity[signed.offset_header as usize..signed.offset_end as usize];
                let sig = &parsed.parts[parts[1] as usize];
                let file = tempfile::NamedTempFile::new()?;
                tokio::fs::write(file.path(), sig.contents()).await?;
                let mut args = vec!["--verify".into()];
                if !allow_interactive_decrypt {
                    args.extend(["--pinentry-mode".into(), "cancel".into()]);
                }
                args.push(file.path().to_string_lossy().into_owned());
                args.push("-".into());
                let (_, status) = self.run(&args, Some(data)).await?;
                signature = valid_signature(&status);
                if signature.is_none() {
                    return Err(error("The digital signature could not be verified"));
                }
                entity = data.to_vec();
                break;
            }
            break;
        }
        if !encrypted && signature.is_none() {
            return Err(error(
                "No supported OpenPGP/MIME content found. For signed mail, download the original .eml and open it from Security settings",
            ));
        }

        let (text, html, attachments) = extract_in_memory_content(&entity)?;
        let attachment_count = attachments.len();
        let protection = if encrypted {
            "Decrypted; integrity verified."
        } else {
            "Not encrypted."
        };
        let enc_state = if encrypted {
            EncryptionState::Decrypted
        } else {
            EncryptionState::None
        };
        let (sig_state, signer, signature_status) = match signature {
            Some(fpr)
                if expected_fingerprint
                    .is_some_and(|expected| expected.eq_ignore_ascii_case(&fpr)) =>
            {
                let signer = SignerIdentity {
                    name: String::new(),
                    organization: String::new(),
                    email: String::new(),
                    issuer_cn: "Verified OpenPGP key".into(),
                    issuer_dn: String::new(),
                    fingerprint: fpr.clone(),
                    not_before: None,
                    not_after: None,
                    trust_state: CertificateTrustState::Trusted,
                    certificate_id: None,
                    detail: format!("Matches your verified OpenPGP key {fpr}"),
                };
                (
                    SignatureState::ValidTrusted,
                    Some(signer),
                    format!("Valid signature from the verified key {fpr}."),
                )
            }
            Some(fpr) => {
                let signer = SignerIdentity {
                    name: String::new(),
                    organization: String::new(),
                    email: String::new(),
                    issuer_cn: "Unverified OpenPGP key".into(),
                    issuer_dn: String::new(),
                    fingerprint: fpr.clone(),
                    not_before: None,
                    not_after: None,
                    trust_state: CertificateTrustState::Default,
                    certificate_id: None,
                    detail: format!(
                        "Valid signature from {fpr}. Sender identity has not been verified against this key."
                    ),
                };
                (
                    SignatureState::ValidUnknownSigner,
                    Some(signer),
                    format!(
                        "Valid signature from {fpr}. The sender's identity has not been verified against this key."
                    ),
                )
            }
            None => (
                SignatureState::None,
                None,
                "No verified digital signature; sender identity is unverified.".to_owned(),
            ),
        };
        let summary = build_security_summary(
            SecurityProtocol::OpenPgp,
            &enc_state,
            &sig_state,
            signer.as_ref(),
        );
        let status = format!(
            "{protection} {signature_status} {attachment_count} attachment(s). Outer subject and addresses are not authenticated by this signature."
        );
        Ok(OpenedMessage {
            security: MessageSecurityStatus {
                protocol: SecurityProtocol::OpenPgp,
                encryption: enc_state,
                signature: sig_state,
                signer,
                summary,
                outer_headers_unauthenticated: true,
                requires_unlock: false,
                collected_certs: 0,
            },
            text,
            html,
            attachments,
            status,
            mime: entity,
        })
    }
}

pub(crate) fn validate_listing(
    listing: &str,
    key: &str,
    email: &str,
    capability: char,
) -> Result<()> {
    let mut primary = false;
    let mut exact = false;
    let mut valid = false;
    let mut uid = false;
    for line in listing.lines() {
        let fields: Vec<_> = line.split(':').collect();
        if fields.len() < 10 {
            continue;
        }
        match fields[0] {
            "pub" | "sec" => {
                primary = true;
                valid = !matches!(fields[1], "r" | "e" | "d" | "i")
                    && fields
                        .get(11)
                        .is_some_and(|value| value.contains(capability) && !value.contains('D'))
                    && fields[6].parse::<i64>().map_or(true, |expiry| {
                        expiry == 0 || expiry > chrono::Utc::now().timestamp()
                    });
            }
            "sub" | "ssb" => primary = false,
            "fpr" if primary => {
                exact = fields[9] == key;
                primary = false;
            }
            "uid" if !matches!(fields[1], "r" | "e" | "i") => {
                let value = decode_colon(fields[9]);
                if value.contains(['\r', '\n', '\0']) {
                    continue;
                }
                let parsed = mail_parser::MessageParser::default()
                    .parse(&format!("From: {value}\r\n\r\n").into_bytes())
                    .and_then(|m| {
                        m.from()
                            .and_then(|a| a.first())
                            .and_then(|a| a.address())
                            .map(str::to_owned)
                    });
                uid |= parsed.is_some_and(|address| address.eq_ignore_ascii_case(email));
            }
            _ => {}
        }
    }
    if exact && valid && uid {
        Ok(())
    } else {
        Err(error(
            "Key must be valid, match the email address, and support the requested operation",
        ))
    }
}

pub fn decode_colon(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut result = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"\\x")
            && i + 3 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 4])
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            result.push(byte);
            i += 4;
            continue;
        }
        result.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&result).into_owned()
}

pub(crate) fn invalid_signature(status: &str) -> bool {
    status.lines().any(|s| {
        ["BADSIG", "ERRSIG", "EXPKEYSIG", "REVKEYSIG", "EXPSIG"]
            .iter()
            .any(|bad| {
                s.strip_prefix("[GNUPG:] ")
                    .and_then(|s| s.split_whitespace().next())
                    == Some(*bad)
            })
    })
}

pub(crate) fn valid_signature(status: &str) -> Option<String> {
    if invalid_signature(status) {
        return None;
    }
    status
        .lines()
        .find_map(|s| s.strip_prefix("[GNUPG:] VALIDSIG "))
        .and_then(|s| {
            let fields: Vec<_> = s.split_whitespace().collect();
            normalize_openpgp_fingerprint(fields.get(9).or_else(|| fields.first()).copied()?, false)
                .ok()
        })
}

pub(crate) fn authenticated_decryption(status: &str) -> bool {
    let has = |tag: &str| status.lines().any(|line| line == format!("[GNUPG:] {tag}"));
    let aead = status
        .lines()
        .filter_map(|s| s.strip_prefix("[GNUPG:] DECRYPTION_INFO "))
        .any(|s| s.split_whitespace().nth(2).is_some_and(|v| v != "0"));
    has("DECRYPTION_OKAY")
        && has("END_DECRYPTION")
        && (has("GOODMDC") || aead)
        && !has("BADMDC")
        && !has("DECRYPTION_FAILED")
}

pub(crate) fn partial_recipient_decryption(status: &str) -> bool {
    let last = status.lines().last();
    authenticated_decryption(status)
        && !invalid_signature(status)
        && status
            .lines()
            .any(|line| line == "[GNUPG:] NO_SECKEY 0000000000000000")
        && ["[GNUPG:] BEGIN_DECRYPTION", "[GNUPG:] END_DECRYPTION"]
            .iter()
            .all(|tag| status.lines().filter(|line| line == tag).count() == 1)
        && status.lines().all(|line| {
            match line
                .strip_prefix("[GNUPG:] ")
                .and_then(|event| event.split_ascii_whitespace().next())
            {
                Some("FAILURE") => {
                    line == "[GNUPG:] FAILURE gpg-exit 33554433" && last == Some(line)
                }
                Some("ERROR" | "BADARMOR" | "NODATA" | "UNEXPECTED") => false,
                _ => true,
            }
        })
}
