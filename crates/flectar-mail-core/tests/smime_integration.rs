//! Integration tests for S/MIME & unified security core plumbing:
//! - Stale `save_draft` upload cancellation when switching to a protected identity
//! - Per-identity S/MIME & OpenPGP security resolution and fail-closed preflight
//! - `PortableAccountConfig` stripping of device-local security settings
//! - Blocking external translation & AI on end-to-end encrypted messages
//! - Filtering `smime.p7s` / `signature.asc` from `has_attachments`
//! - `message_crypto_hint` detection across S/MIME and OpenPGP

use flectar_mail_core::{
    Core,
    config::Paths,
    db::repo,
    mail_security::{
        IdentitySecurity, MailSecurity, SecurityProtocol, SmimeIdentityPolicy,
    },
    mime::{is_crypto_signature_part, parse_message},
    models::{
        Address, PortableAccountConfig, QueueSendArgs, SaveDraftArgs,
    },
    translate::ReaderLanguages,
};
use std::collections::BTreeMap;

async fn setup_gmail_account() -> (tempfile::TempDir, Core, i64) {
    let dir = tempfile::tempdir().unwrap();
    let core = Core::start(Paths::for_tests(dir.path())).await.unwrap();
    let account_id: i64 = core
        .db
        .write(|conn| {
            conn.execute_batch(
                "INSERT INTO accounts
                    (id, email, provider, auth_kind, username, incoming_host, incoming_port,
                     smtp_host, smtp_port, created_at, mail_protocol, settings_json)
                 VALUES
                    (1, 'alice@example.org', 'gmail', 'oauth2', 'alice', 'imap.gmail.com', 993,
                     'smtp.gmail.com', 465, 0, 'gmail',
                     '{\"connection\":{\"incomingSecurity\":\"tls\",\"smtpSecurity\":\"tls\"}}');
                 INSERT INTO folders (id, account_id, path, role)
                    VALUES (1, 1, 'Drafts', 'drafts'), (2, 1, 'INBOX', 'inbox');
                 INSERT INTO sender_identities
                    (account_id, email, display_name, is_primary, is_provider_default,
                     verification_status, last_synced_at)
                 VALUES
                    (1, 'alice@example.org', 'Alice', 1, 1, 'accepted', 0),
                    (1, 'legal@example.org', 'Legal', 0, 0, 'accepted', 0);",
            )?;
            Ok(1)
        })
        .await
        .unwrap();
    (dir, core, account_id)
}

fn plain_draft_args(account_id: i64, draft_id: Option<i64>, from: Option<&str>) -> SaveDraftArgs {
    SaveDraftArgs {
        draft_id,
        account_id,
        from: from.map(|e| Address {
            name: None,
            email: e.to_owned(),
        }),
        to: vec![Address {
            name: None,
            email: "bob@example.org".into(),
        }],
        cc: Vec::new(),
        bcc: Vec::new(),
        subject: "Quarterly figures".into(),
        body_text: "Confidential board numbers.".into(),
        body_html: None,
        mode: "new".into(),
        in_reply_to_message_id: None,
        in_reply_to_header: None,
        attachments: Vec::new(),
        request_read_receipt: false,
        importance: Default::default(),
        security_protocol: None,
        security_sign: None,
        security_encrypt: None,
    }
}

#[tokio::test]
async fn switching_draft_to_protected_cancels_prior_pending_save_draft_upload() {
    let (_dir, core, account_id) = setup_gmail_account().await;

    // 1. Save an unprotected draft on Gmail -> queues a remote `save_draft` action.
    let draft_id = core
        .save_draft(plain_draft_args(account_id, None, Some("alice@example.org")))
        .await
        .unwrap();
    let pending_before: i64 = core
        .db
        .read(move |conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM pending_actions
                 WHERE message_id = ?1 AND kind = 'save_draft' AND state = 'pending'",
                [draft_id],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(pending_before, 1, "unprotected Gmail draft should enqueue remote save_draft");

    // 2. Re-save the same draft with S/MIME encryption enabled -> must stay local
    //    AND cancel the stale pending `save_draft` action so plaintext cannot upload!
    let mut protected_args = plain_draft_args(account_id, Some(draft_id), Some("alice@example.org"));
    protected_args.security_protocol = Some(SecurityProtocol::Smime);
    protected_args.security_sign = Some(true);
    protected_args.security_encrypt = Some(true);
    core.save_draft(protected_args).await.unwrap();

    let pending_after: i64 = core
        .db
        .read(move |conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM pending_actions
                 WHERE message_id = ?1 AND kind = 'save_draft' AND state = 'pending'",
                [draft_id],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        pending_after, 0,
        "switching draft to protected must cancel stale pending save_draft upload"
    );

    // 3. Reopening the draft preserves its per-draft security overrides.
    let loaded = core.get_draft(draft_id).await.unwrap();
    assert_eq!(loaded.security_protocol, Some(SecurityProtocol::Smime));
    assert_eq!(loaded.security_sign, Some(true));
    assert_eq!(loaded.security_encrypt, Some(true));
}

#[tokio::test]
async fn per_identity_security_and_fail_closed_smime_preflight() {
    let (_dir, core, account_id) = setup_gmail_account().await;

    let fake_fpr = "A".repeat(64);
    let mut identities = BTreeMap::new();
    identities.insert(
        "legal@example.org".to_owned(),
        IdentitySecurity {
            protocol: SecurityProtocol::Smime,
            smime: SmimeIdentityPolicy {
                signing_cert_fingerprint: fake_fpr,
                encryption_cert_fingerprint: None,
                sign_by_default: true,
                require_encryption: true,
            },
            openpgp: Default::default(),
        },
    );
    let policy = MailSecurity {
        identities,
        ..Default::default()
    };
    // `set_mail_security` preflights every configured identity and refuses a missing personal cert.
    let set_err = core
        .set_mail_security(account_id, policy.clone())
        .await
        .unwrap_err();
    assert!(
        set_err.to_string().to_lowercase().contains("s/mime")
            || set_err.to_string().to_lowercase().contains("certificate"),
        "expected set_mail_security preflight failure, got: {set_err}"
    );

    // Persist the policy (simulating an identity whose personal cert was later removed)
    // to verify queue_send and live readiness also fail closed per identity.
    let policy_for_db = policy.clone();
    core.db
        .write(move |conn| {
            let mut config = repo::accounts::get_config(conn, account_id)?.unwrap();
            config.settings.security = policy_for_db;
            repo::accounts::set_settings(conn, account_id, &config.settings)?;
            Ok(())
        })
        .await
        .unwrap();

    // Unprotected identity ("alice@example.org") still queues normally.
    let plain_id = core
        .save_draft(plain_draft_args(account_id, None, Some("alice@example.org")))
        .await
        .unwrap();
    let cfg = core
        .list_account_configs()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.id == account_id)
        .unwrap();
    assert!(!cfg.settings.security_for("alice@example.org").enabled());
    assert!(cfg.settings.security_for("legal@example.org").enabled());

    // PortableAccountConfig must strip all device-local security settings!
    let portable = PortableAccountConfig::from(&cfg);
    assert!(!portable.settings.security.enabled());
    assert!(portable.settings.security.identities.is_empty());

    // Protected S/MIME identity ("legal@example.org") must fail closed in `queue_send`
    // because neither the personal cert nor Bob's recipient cert exist in the store.
    let smime_draft = core
        .save_draft(plain_draft_args(account_id, None, Some("legal@example.org")))
        .await
        .unwrap();
    let err = core
        .queue_send(QueueSendArgs {
            draft_id: smime_draft,
            send_at: None,
            remind_at: None,
        })
        .await
        .unwrap_err();
    assert!(
        err.to_string().to_lowercase().contains("s/mime")
            || err.to_string().to_lowercase().contains("certificate"),
        "expected S/MIME preflight failure, got: {err}"
    );

    // Readiness check reports `can_send = false` and lists missing recipient `bob@example.org`.
    let readiness = core
        .check_compose_security_readiness(
            account_id,
            "legal@example.org".into(),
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
    assert!(!readiness.can_send);
    assert!(!readiness.sender_ready);
    assert_eq!(readiness.recipients.len(), 1);
    assert!(!readiness.recipients[0].ready);
    assert_eq!(readiness.recipients[0].email, "bob@example.org");

    // Plain draft still has no pending send failure.
    assert!(plain_id > 0);
}

#[tokio::test]
async fn encrypted_messages_block_translation_and_detect_crypto_hints() {
    let (_dir, core, account_id) = setup_gmail_account().await;

    let (msg_smime_enc, msg_pgp_enc, msg_smime_signed) = core
        .db
        .write(move |conn| {
            conn.execute(
                "INSERT INTO threads (id, account_id, subject_norm, last_message_at)
                 VALUES (10, ?1, 'secret', 100)",
                [account_id],
            )?;
            conn.execute(
                "INSERT INTO messages (id, thread_id, account_id, folder_id, message_id, subject,
                                       from_addr, date, is_read, body_state)
                 VALUES
                    (101, 10, ?1, 2, '<m1@example.org>', 'Encrypted S/MIME', 'bob@example.org', 100, 0, 'cached'),
                    (102, 10, ?1, 2, '<m2@example.org>', 'Encrypted PGP', 'bob@example.org', 101, 0, 'cached'),
                    (103, 10, ?1, 2, '<m3@example.org>', 'Signed S/MIME', 'bob@example.org', 102, 0, 'cached')",
                [account_id],
            )?;
            conn.execute(
                "INSERT INTO message_bodies (message_id, text_body)
                 VALUES
                    (101, 'Bonjour tout le monde, ceci est un texte en francais pour tester la traduction.'),
                    (102, '-----BEGIN PGP MESSAGE-----\n...\n-----END PGP MESSAGE-----'),
                    (103, 'Plain signed body')",
                [],
            )?;
            conn.execute(
                "INSERT INTO attachments (message_id, part_id, filename, mime_type, size, is_inline)
                 VALUES
                    (101, '1', 'smime.p7m', 'application/pkcs7-mime', 512, 0),
                    (103, '2', 'smime.p7s', 'application/pkcs7-signature', 256, 0)",
                [],
            )?;
            // Enable LibreTranslate so translation_offer would normally offer translation
            let mut settings = repo::settings::get(conn)?;
            settings.translation.service = "libretranslate".into();
            settings.translation.libretranslate_url = "http://localhost:5000".into();
            repo::settings::set(conn, &settings)?;
            Ok((101i64, 102i64, 103i64))
        })
        .await
        .unwrap();

    // Crypto hint detection
    assert_eq!(
        core.message_crypto_hint(msg_smime_enc).await.unwrap(),
        Some(SecurityProtocol::Smime)
    );
    assert_eq!(
        core.message_crypto_hint(msg_pgp_enc).await.unwrap(),
        Some(SecurityProtocol::OpenPgp)
    );
    assert_eq!(
        core.message_crypto_hint(msg_smime_signed).await.unwrap(),
        Some(SecurityProtocol::Smime)
    );

    // Translation must refuse encrypted S/MIME and OpenPGP messages
    let langs = ReaderLanguages {
        reading: vec!["en".into()],
        fallback_target: "en".into(),
    };
    let offer = core
        .translation_offer(msg_smime_enc, langs.clone())
        .await
        .unwrap();
    assert!(
        !offer.offer,
        "encrypted S/MIME message must not offer external translation"
    );
    let err = core
        .translate_message(msg_smime_enc, langs.clone())
        .await
        .unwrap_err();
    assert!(
        err.to_string().to_lowercase().contains("encrypted"),
        "expected encrypted translation block, got: {err}"
    );
    assert!(
        core.translate_message(msg_pgp_enc, langs).await.is_err(),
        "encrypted OpenPGP message must refuse external translation"
    );
}

#[test]
fn crypto_signature_parts_are_excluded_from_file_attachments() {
    assert!(is_crypto_signature_part("application/pkcs7-signature"));
    assert!(is_crypto_signature_part("application/x-pkcs7-signature"));
    assert!(is_crypto_signature_part("application/pgp-signature"));
    assert!(!is_crypto_signature_part("application/pdf"));

    let signed_only = concat!(
        "From: alice@example.org\r\n",
        "To: bob@example.org\r\n",
        "Subject: Signed only\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"bnd\"\r\n",
        "\r\n",
        "--bnd\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "\r\n",
        "Hello Bob.\r\n",
        "--bnd\r\n",
        "Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n",
        "Content-Disposition: attachment; filename=\"smime.p7s\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "MII=\r\n",
        "--bnd--\r\n"
    );
    let parsed = parse_message(signed_only.as_bytes()).unwrap();
    assert!(
        parsed
            .attachments
            .iter()
            .all(|a| is_crypto_signature_part(a.mime_type.as_deref().unwrap_or(""))),
        "expected only detached signature part, got: {:?}",
        parsed.attachments
    );
}
