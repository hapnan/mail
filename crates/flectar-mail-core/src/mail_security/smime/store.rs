//! S/MIME public certificate repository (SQLite) and sealed private key vault
//! (`smime-keys.sealed`, encrypted with AES-256-GCM under `Slot::SmimeMasterKey`).
//!
//! Private key bytes never enter SQLite, logs, or database snapshots.

use super::trust::{CertPurpose, TrustContext, verify_certificate};
use super::x509::ParsedCert;
use crate::accounts::credentials::{self, CredentialStore, Slot};
use crate::config::Paths;
use crate::error::{CoreError, Result};
use crate::mail_security::types::{
    CertificateSource, CertificateTrustState, SmimeCertificateInfo,
};
use base64::Engine as _;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use zeroize::{Zeroize, Zeroizing};

const VAULT_FILE_NAME: &str = "smime-keys.sealed";
const VAULT_TAG: &[u8; 8] = b"FMSMK001";
const SALT_LEN: usize = 32;
const HEADER_LEN: usize = VAULT_TAG.len() + SALT_LEN + NONCE_LEN;
const KEY_INFO: &[u8] = b"flectar-mail smime private key vault v1";
const MAX_VAULT_BYTES: u64 = 4 * 1024 * 1024;
const APP_ACCOUNT_ID: i64 = 0;

fn vault_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn vault_path(paths: &Paths) -> PathBuf {
    paths.data_dir.join(VAULT_FILE_NAME)
}

// ---------------------------------------------------------------------------
// Sealed Private Key Vault (smime-keys.sealed)
// ---------------------------------------------------------------------------

fn derive_vault_key(master: &[u8], salt: &[u8]) -> Result<LessSafeKey> {
    let mut bytes = [0u8; 32];
    Salt::new(HKDF_SHA256, salt)
        .extract(master)
        .expand(&[KEY_INFO], &AES_256_GCM)
        .and_then(|okm| okm.fill(&mut bytes))
        .map_err(|_| vault_err("failed to derive S/MIME vault wrapping key"))?;
    let unbound = UnboundKey::new(&AES_256_GCM, &bytes)
        .map_err(|_| vault_err("failed to initialize S/MIME vault cipher"));
    bytes.zeroize();
    Ok(LessSafeKey::new(unbound?))
}

fn load_or_create_master_key(
    credentials: &dyn CredentialStore,
    create_if_missing: bool,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    match credentials.load(APP_ACCOUNT_ID, Slot::SmimeMasterKey) {
        Ok(encoded) => {
            let mut raw = base64::engine::general_purpose::STANDARD
                .decode(encoded.trim())
                .map_err(|_| vault_err("stored S/MIME master key is malformed"))?;
            if raw.len() < 16 {
                raw.zeroize();
                return Err(vault_err("stored S/MIME master key is too short"));
            }
            Ok(Some(Zeroizing::new(raw)))
        }
        Err(error) if credentials::is_missing(&error) => {
            if !create_if_missing {
                return Ok(None);
            }
            let mut key = vec![0u8; 32];
            SystemRandom::new()
                .fill(&mut key)
                .map_err(|_| vault_err("failed to generate random S/MIME master key"))?;
            let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&key));
            credentials.store(APP_ACCOUNT_ID, Slot::SmimeMasterKey, &encoded)?;
            Ok(Some(Zeroizing::new(key)))
        }
        Err(error) => Err(error),
    }
}

fn read_vault_map(
    path: &Path,
    credentials: &dyn CredentialStore,
) -> Result<BTreeMap<String, String>> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => return Err(err.into()),
    };
    let mut sealed = Vec::new();
    file.take(MAX_VAULT_BYTES + 1).read_to_end(&mut sealed)?;
    if sealed.len() as u64 > MAX_VAULT_BYTES
        || sealed.len() < HEADER_LEN
        || &sealed[..VAULT_TAG.len()] != VAULT_TAG
    {
        return Err(vault_err(
            "S/MIME private key vault is corrupted or truncated",
        ));
    }
    let Some(master) = load_or_create_master_key(credentials, false)? else {
        return Err(CoreError::CredentialStoreUnavailable(
            "S/MIME private key vault exists, but its wrapping key is unavailable in the credential store"
                .into(),
        ));
    };
    let (header, body) = sealed.split_at_mut(HEADER_LEN);
    let salt = &header[VAULT_TAG.len()..VAULT_TAG.len() + SALT_LEN];
    let nonce = Nonce::try_assume_unique_for_key(&header[VAULT_TAG.len() + SALT_LEN..])
        .map_err(|_| vault_err("invalid S/MIME vault nonce"))?;
    let key = derive_vault_key(&master, salt)?;
    let plain = key
        .open_in_place(nonce, Aad::from(VAULT_TAG), body)
        .map_err(|_| {
            CoreError::CredentialStoreUnavailable(
                "S/MIME private key vault could not be unlocked with the stored key".into(),
            )
        })?;
    let map = serde_json::from_slice(plain)
        .map_err(|_| vault_err("S/MIME private key vault payload is malformed"));
    plain.zeroize();
    map
}

fn write_vault_map(
    path: &Path,
    credentials: &dyn CredentialStore,
    map: &BTreeMap<String, String>,
) -> Result<()> {
    let master = load_or_create_master_key(credentials, true)?
        .ok_or_else(|| vault_err("could not obtain S/MIME master key"))?;
    let mut header = [0u8; HEADER_LEN];
    header[..VAULT_TAG.len()].copy_from_slice(VAULT_TAG);
    SystemRandom::new()
        .fill(&mut header[VAULT_TAG.len()..])
        .map_err(|_| vault_err("failed to generate vault randomness"))?;
    let salt = &header[VAULT_TAG.len()..VAULT_TAG.len() + SALT_LEN];
    let nonce = Nonce::try_assume_unique_for_key(&header[VAULT_TAG.len() + SALT_LEN..])
        .map_err(|_| vault_err("invalid S/MIME vault nonce"))?;
    let mut body = serde_json::to_vec(map)?;
    let key = derive_vault_key(&master, salt)?;
    if key
        .seal_in_place_append_tag(nonce, Aad::from(VAULT_TAG), &mut body)
        .is_err()
    {
        body.zeroize();
        return Err(vault_err("failed to seal S/MIME private key vault"));
    }
    if (HEADER_LEN + body.len()) as u64 > MAX_VAULT_BYTES {
        return Err(vault_err("S/MIME private key vault exceeds 4 MiB limit"));
    }
    atomic_replace(path, &header, &body)
}

fn atomic_replace(path: &Path, header: &[u8], body: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(header)?;
    tmp.write_all(body)?;
    tmp.as_file_mut().sync_all()?;
    tmp.persist(path).map_err(|e| CoreError::Io(e.error))?;
    Ok(())
}

fn wipe_map(mut map: BTreeMap<String, String>) {
    for (_, mut val) in std::mem::take(&mut map) {
        val.zeroize();
    }
}

pub(crate) fn vault_store_key(
    paths: &Paths,
    credentials: &dyn CredentialStore,
    sha256_fpr: &str,
    pkcs8_der: &[u8],
) -> Result<()> {
    let _guard = vault_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let path = vault_path(paths);
    let mut map = read_vault_map(&path, credentials)?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(pkcs8_der);
    if let Some(mut old) = map.insert(sha256_fpr.to_ascii_uppercase(), encoded) {
        old.zeroize();
    }
    let res = write_vault_map(&path, credentials, &map);
    wipe_map(map);
    res
}

pub(crate) fn vault_load_key(
    paths: &Paths,
    credentials: &dyn CredentialStore,
    sha256_fpr: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let _guard = vault_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let path = vault_path(paths);
    let mut map = read_vault_map(&path, credentials)?;
    let entry = map.remove(&sha256_fpr.to_ascii_uppercase());
    wipe_map(map);
    match entry {
        Some(mut b64) => {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|_| vault_err("corrupted private key entry in S/MIME vault"));
            b64.zeroize();
            Ok(Some(Zeroizing::new(decoded?)))
        }
        None => Ok(None),
    }
}

pub(crate) fn vault_load_all_keys(
    paths: &Paths,
    credentials: &dyn CredentialStore,
) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>> {
    let _guard = vault_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let path = vault_path(paths);
    let map = read_vault_map(&path, credentials)?;
    let mut out = BTreeMap::new();
    for (fpr, mut b64) in map {
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
            out.insert(fpr, Zeroizing::new(decoded));
        }
        b64.zeroize();
    }
    Ok(out)
}

pub(crate) fn vault_delete_key(
    paths: &Paths,
    credentials: &dyn CredentialStore,
    sha256_fpr: &str,
) -> Result<()> {
    let _guard = vault_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let path = vault_path(paths);
    if !path.exists() {
        return Ok(());
    }
    let mut map = read_vault_map(&path, credentials)?;
    let changed = if let Some(mut old) = map.remove(&sha256_fpr.to_ascii_uppercase()) {
        old.zeroize();
        true
    } else {
        false
    };
    let res = if changed {
        write_vault_map(&path, credentials, &map)
    } else {
        Ok(())
    };
    wipe_map(map);
    res
}

fn vault_err(message: &str) -> CoreError {
    CoreError::Other(format!("S/MIME vault: {message}"))
}

// ---------------------------------------------------------------------------
// SQLite Certificate Store
// ---------------------------------------------------------------------------

pub(crate) fn upsert_certificate(
    conn: &Connection,
    cert: &ParsedCert,
    source: CertificateSource,
    is_personal: bool,
    trust_override: Option<CertificateTrustState>,
    source_message_id: Option<i64>,
    now_secs: i64,
) -> Result<i64> {
    let existing: Option<(i64, bool, String)> = conn
        .query_row(
            "SELECT id, is_personal, trust_state FROM smime_certificates WHERE sha256_fpr = ?1",
            params![cert.sha256_fpr],
            |row| Ok((row.get(0)?, row.get::<_, i64>(1)? != 0, row.get(2)?)),
        )
        .optional()?;

    let cert_id = if let Some((id, prev_personal, _prev_trust)) = existing {
        let personal = prev_personal || is_personal;
        let trust_sql = trust_override.map(CertificateTrustState::as_str);
        if let Some(trust_str) = trust_sql {
            conn.execute(
                "UPDATE smime_certificates
                 SET is_personal = ?2, trust_state = ?3, last_seen_at = ?4,
                     source = CASE WHEN ?5 = 'imported_personal' THEN ?5
                                   WHEN ?5 = 'imported_ca' AND source = 'collected_mail' THEN ?5
                                   WHEN ?5 = 'imported_recipient' AND source = 'collected_mail' THEN ?5
                                   ELSE source END
                 WHERE id = ?1",
                params![id, i64::from(personal), trust_str, now_secs, source.as_str()],
            )?;
        } else {
            conn.execute(
                "UPDATE smime_certificates
                 SET is_personal = ?2, last_seen_at = ?3,
                     source = CASE WHEN ?4 = 'imported_personal' THEN ?4
                                   WHEN ?4 = 'imported_ca' AND source = 'collected_mail' THEN ?4
                                   WHEN ?4 = 'imported_recipient' AND source = 'collected_mail' THEN ?4
                                   ELSE source END
                 WHERE id = ?1",
                params![id, i64::from(personal), now_secs, source.as_str()],
            )?;
        }
        id
    } else {
        let trust_str = trust_override
            .unwrap_or(CertificateTrustState::Default)
            .as_str();
        conn.execute(
            "INSERT INTO smime_certificates (
                sha256_fpr, sha1_fpr, der, subject_cn, subject_org, subject_dn,
                issuer_cn, issuer_dn, serial_hex, not_before, not_after,
                can_sign, can_encrypt, is_ca, is_personal,
                source, trust_state, first_seen_at, last_seen_at, source_message_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?18, ?19)",
            params![
                cert.sha256_fpr,
                cert.sha1_fpr,
                cert.der,
                cert.subject_cn,
                cert.subject_org,
                cert.subject_dn,
                cert.issuer_cn,
                cert.issuer_dn,
                cert.serial_hex,
                cert.not_before,
                cert.not_after,
                i64::from(cert.can_sign()),
                i64::from(cert.can_encrypt()),
                i64::from(cert.is_ca()),
                i64::from(is_personal),
                source.as_str(),
                trust_str,
                now_secs,
                source_message_id,
            ],
        )?;
        conn.last_insert_rowid()
    };

    for email in cert.effective_emails() {
        conn.execute(
            "INSERT OR IGNORE INTO smime_cert_emails (cert_id, email) VALUES (?1, ?2)",
            params![cert_id, email],
        )?;
    }

    Ok(cert_id)
}

/// Safely collect certificates from a **cryptographically verified** CMS `SignedData`:
/// - Stores the verified signer's certificate under its own verified SAN/Subject email(s).
/// - Captures sibling leaf certificates in `bundled_certs` matching the signer's email(s)
///   (handling corporate dual-cert signing + encryption deployments).
/// - Captures non-root intermediate CA certificates (`is_ca && !is_self_issued`) with
///   `trust_state = 'default'` (never auto-trusting root CAs).
pub(crate) fn collect_verified_signer_certificates(
    conn: &Connection,
    signer: &ParsedCert,
    bundled_certs: &[ParsedCert],
    source_message_id: Option<i64>,
    now_secs: i64,
) -> Result<usize> {
    let mut collected = 0usize;
    let signer_emails: HashSet<String> = signer.effective_emails().into_iter().collect();

    if !signer.is_ca() && !signer_emails.is_empty() {
        let existed = cert_exists(conn, &signer.sha256_fpr)?;
        upsert_certificate(
            conn,
            signer,
            CertificateSource::CollectedMail,
            false,
            None,
            source_message_id,
            now_secs,
        )?;
        if !existed {
            collected += 1;
        }
    }

    for cert in bundled_certs {
        if cert.sha256_fpr == signer.sha256_fpr {
            continue;
        }
        if cert.is_ca() {
            // Only collect non-root intermediates for path building; never auto-trust roots.
            if !cert.is_self_issued() {
                let existed = cert_exists(conn, &cert.sha256_fpr)?;
                upsert_certificate(
                    conn,
                    cert,
                    CertificateSource::CollectedMail,
                    false,
                    None,
                    source_message_id,
                    now_secs,
                )?;
                if !existed {
                    collected += 1;
                }
            }
        } else {
            // Collect sibling leaf cert (e.g. encryption cert in dual-cert PKI)
            // ONLY if its own verified SAN/Subject email overlaps the verified signer's email.
            let shares_email = cert
                .effective_emails()
                .iter()
                .any(|e| signer_emails.contains(e));
            if shares_email {
                let existed = cert_exists(conn, &cert.sha256_fpr)?;
                upsert_certificate(
                    conn,
                    cert,
                    CertificateSource::CollectedMail,
                    false,
                    None,
                    source_message_id,
                    now_secs,
                )?;
                if !existed {
                    collected += 1;
                }
            }
        }
    }

    Ok(collected)
}

fn cert_exists(conn: &Connection, sha256_fpr: &str) -> Result<bool> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT id FROM smime_certificates WHERE sha256_fpr = ?1",
            params![sha256_fpr],
            |row| row.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

pub(crate) fn list_certificates(
    conn: &Connection,
    now_secs: i64,
) -> Result<Vec<SmimeCertificateInfo>> {
    let mut stmt = conn.prepare(
        "SELECT id, sha256_fpr, sha1_fpr, subject_cn, subject_org, subject_dn,
                issuer_cn, issuer_dn, serial_hex, not_before, not_after,
                can_sign, can_encrypt, is_ca, is_personal, source, trust_state
         FROM smime_certificates
         ORDER BY is_personal DESC, is_ca DESC, not_after DESC, id DESC",
    )?;
    let rows = stmt
        .query_map([], |row| {
            let not_before: i64 = row.get(9)?;
            let not_after: i64 = row.get(10)?;
            Ok(SmimeCertificateInfo {
                id: row.get(0)?,
                sha256_fpr: row.get(1)?,
                sha1_fpr: row.get(2)?,
                subject_cn: row.get(3)?,
                subject_org: row.get(4)?,
                subject_dn: row.get(5)?,
                issuer_cn: row.get(6)?,
                issuer_dn: row.get(7)?,
                serial_hex: row.get(8)?,
                not_before,
                not_after,
                can_sign: row.get::<_, i64>(11)? != 0,
                can_encrypt: row.get::<_, i64>(12)? != 0,
                is_ca: row.get::<_, i64>(13)? != 0,
                is_personal: row.get::<_, i64>(14)? != 0,
                source: CertificateSource::parse(&row.get::<_, String>(15)?),
                trust_state: CertificateTrustState::parse(&row.get::<_, String>(16)?),
                emails: Vec::new(),
                expired: now_secs > not_after,
                not_yet_valid: now_secs < not_before,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut out = rows;
    let mut email_stmt = conn.prepare(
        "SELECT email FROM smime_cert_emails WHERE cert_id = ?1 ORDER BY email ASC",
    )?;
    for item in &mut out {
        item.emails = email_stmt
            .query_map([item.id], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
    }
    Ok(out)
}

pub(crate) fn get_cert_by_fpr(
    conn: &Connection,
    sha256_fpr: &str,
    now_secs: i64,
) -> Result<Option<(ParsedCert, SmimeCertificateInfo)>> {
    let fpr = sha256_fpr.trim().to_ascii_uppercase();
    let row = conn
        .query_row(
            "SELECT id, sha256_fpr, sha1_fpr, der, subject_cn, subject_org, subject_dn,
                    issuer_cn, issuer_dn, serial_hex, not_before, not_after,
                    can_sign, can_encrypt, is_ca, is_personal, source, trust_state
             FROM smime_certificates WHERE sha256_fpr = ?1",
            params![fpr],
            |row| {
                let not_before: i64 = row.get(10)?;
                let not_after: i64 = row.get(11)?;
                let der: Vec<u8> = row.get(3)?;
                let info = SmimeCertificateInfo {
                    id: row.get(0)?,
                    sha256_fpr: row.get(1)?,
                    sha1_fpr: row.get(2)?,
                    subject_cn: row.get(4)?,
                    subject_org: row.get(5)?,
                    subject_dn: row.get(6)?,
                    issuer_cn: row.get(7)?,
                    issuer_dn: row.get(8)?,
                    serial_hex: row.get(9)?,
                    not_before,
                    not_after,
                    can_sign: row.get::<_, i64>(12)? != 0,
                    can_encrypt: row.get::<_, i64>(13)? != 0,
                    is_ca: row.get::<_, i64>(14)? != 0,
                    is_personal: row.get::<_, i64>(15)? != 0,
                    source: CertificateSource::parse(&row.get::<_, String>(16)?),
                    trust_state: CertificateTrustState::parse(&row.get::<_, String>(17)?),
                    emails: Vec::new(),
                    expired: now_secs > not_after,
                    not_yet_valid: now_secs < not_before,
                };
                Ok((der, info))
            },
        )
        .optional()?;
    let Some((der, mut info)) = row else {
        return Ok(None);
    };
    let mut email_stmt =
        conn.prepare("SELECT email FROM smime_cert_emails WHERE cert_id = ?1 ORDER BY email ASC")?;
    info.emails = email_stmt
        .query_map([info.id], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let parsed = ParsedCert::from_der(&der)?;
    Ok(Some((parsed, info)))
}

pub(crate) fn get_cert_trust_by_fpr(
    conn: &Connection,
    sha256_fpr: &str,
) -> Result<(Option<i64>, CertificateTrustState)> {
    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT id, trust_state FROM smime_certificates WHERE sha256_fpr = ?1",
            params![sha256_fpr.to_ascii_uppercase()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    Ok(match row {
        Some((id, state)) => (Some(id), CertificateTrustState::parse(&state)),
        None => (None, CertificateTrustState::Default),
    })
}

pub(crate) fn set_trust_state(
    conn: &Connection,
    cert_id: i64,
    state: CertificateTrustState,
) -> Result<()> {
    let updated = conn.execute(
        "UPDATE smime_certificates SET trust_state = ?2 WHERE id = ?1",
        params![cert_id, state.as_str()],
    )?;
    if updated == 0 {
        return Err(CoreError::NotFound("S/MIME certificate".into()));
    }
    Ok(())
}

pub(crate) fn delete_certificate(conn: &Connection, cert_id: i64) -> Result<Option<String>> {
    let fpr: Option<String> = conn
        .query_row(
            "SELECT sha256_fpr FROM smime_certificates WHERE id = ?1",
            params![cert_id],
            |row| row.get(0),
        )
        .optional()?;
    if fpr.is_some() {
        conn.execute("DELETE FROM smime_certificates WHERE id = ?1", params![cert_id])?;
    }
    Ok(fpr)
}

pub(crate) struct StoredTrustMaterials {
    pub intermediates: Vec<ParsedCert>,
    pub trusted_cas: Vec<ParsedCert>,
    pub distrusted_fprs: HashSet<String>,
}

pub(crate) fn load_trust_materials(conn: &Connection) -> Result<StoredTrustMaterials> {
    let mut stmt = conn.prepare(
        "SELECT sha256_fpr, der, is_ca, trust_state FROM smime_certificates
         WHERE is_ca = 1 OR trust_state = 'distrusted'",
    )?;
    let mut intermediates = Vec::new();
    let mut trusted_cas = Vec::new();
    let mut distrusted_fprs = HashSet::new();

    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)? != 0,
                row.get::<_, String>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    for (fpr, der, is_ca, trust_raw) in rows {
        let state = CertificateTrustState::parse(&trust_raw);
        if state == CertificateTrustState::Distrusted {
            distrusted_fprs.insert(fpr);
            continue;
        }
        if is_ca && let Ok(cert) = ParsedCert::from_der(&der) {
            if state == CertificateTrustState::Trusted {
                trusted_cas.push(cert.clone());
            }
            if !cert.is_self_issued() {
                intermediates.push(cert);
            }
        }
    }

    Ok(StoredTrustMaterials {
        intermediates,
        trusted_cas,
        distrusted_fprs,
    })
}

/// Load all personal certificates (including expired ones, so historical encrypted
/// mail remains decryptable).
pub(crate) fn load_personal_certificates(conn: &Connection) -> Result<Vec<ParsedCert>> {
    let mut stmt = conn.prepare(
        "SELECT der FROM smime_certificates WHERE is_personal = 1 ORDER BY not_after DESC",
    )?;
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

/// Select the best valid (non-expired, not-yet-valid, non-distrusted) personal
/// certificate matching `email` for `purpose` (latest `not_after` wins).
pub(crate) fn select_personal_cert_for_email(
    conn: &Connection,
    email: &str,
    purpose: CertPurpose,
    now_secs: i64,
) -> Result<Option<(ParsedCert, SmimeCertificateInfo)>> {
    let normalized = email.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return Ok(None);
    }
    let cap_col = match purpose {
        CertPurpose::Signing => "c.can_sign = 1",
        CertPurpose::Encryption => "c.can_encrypt = 1",
    };
    let sql = format!(
        "SELECT c.sha256_fpr
         FROM smime_certificates c
         JOIN smime_cert_emails e ON e.cert_id = c.id
         WHERE e.email = ?1 AND c.is_personal = 1 AND c.is_ca = 0 AND {cap_col}
           AND c.trust_state != 'distrusted'
           AND c.not_before <= ?2 AND c.not_after >= ?2
         ORDER BY c.not_after DESC, c.id DESC
         LIMIT 1"
    );
    let fpr: Option<String> = conn
        .query_row(&sql, params![normalized, now_secs], |row| row.get(0))
        .optional()?;
    match fpr {
        Some(fpr) => get_cert_by_fpr(conn, &fpr, now_secs),
        None => Ok(None),
    }
}

/// Select the best valid, trusted, encryption-capable certificate for `email`
/// (latest `not_after` wins). Never auto-selects untrusted/self-signed collected
/// certificates unless explicitly marked `trust_state = 'trusted'` or chaining
/// to a trusted CA.
pub(crate) fn select_recipient_encryption_cert(
    conn: &Connection,
    email: &str,
    now_secs: i64,
    use_os_trust: bool,
) -> Result<Option<ParsedCert>> {
    let normalized = email.trim().to_ascii_lowercase();
    let mut stmt = conn.prepare(
        "SELECT c.der, c.trust_state
         FROM smime_certificates c
         JOIN smime_cert_emails e ON e.cert_id = c.id
         WHERE e.email = ?1 AND c.is_ca = 0 AND c.can_encrypt = 1
         ORDER BY c.is_personal DESC, c.not_after DESC",
    )?;
    let candidates = stmt
        .query_map(params![normalized], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    if candidates.is_empty() {
        return Ok(None);
    }

    let trust_mats = load_trust_materials(conn)?;
    for (der, trust_str) in candidates {
        let Ok(cert) = ParsedCert::from_der(&der) else {
            continue;
        };
        let leaf_trust = CertificateTrustState::parse(&trust_str);
        let ctx = TrustContext {
            intermediates: &trust_mats.intermediates,
            user_trusted_cas: &trust_mats.trusted_cas,
            distrusted_fprs: &trust_mats.distrusted_fprs,
            leaf_trust_state: leaf_trust,
            now_secs,
            use_os_trust,
        };
        let outcome = verify_certificate(&cert, CertPurpose::Encryption, Some(&normalized), &ctx);
        if outcome.is_trusted_for_sending() {
            return Ok(Some(cert));
        }
    }
    Ok(None)
}

/// Build the chain of non-root intermediate CA certificates for `leaf` from SQLite
/// so outgoing CMS `SignedData` includes them for recipients.
pub(crate) fn collect_chain_intermediates_for_leaf(
    conn: &Connection,
    leaf: &ParsedCert,
) -> Result<Vec<ParsedCert>> {
    let trust_mats = load_trust_materials(conn)?;
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    seen.insert(leaf.sha256_fpr.clone());
    let mut current = leaf.clone();
    for _ in 0..8 {
        if current.is_self_issued() {
            break;
        }
        let next = trust_mats
            .intermediates
            .iter()
            .find(|c| !seen.contains(&c.sha256_fpr) && current.verify_issued_by(c).is_ok());
        let Some(issuer) = next else {
            break;
        };
        seen.insert(issuer.sha256_fpr.clone());
        chain.push(issuer.clone());
        current = issuer.clone();
    }
    Ok(chain)
}
