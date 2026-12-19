use flectar_mail_core::{
    Core,
    config::Paths,
    db::repo,
    models::{Signature, SignatureDefaults},
};

#[tokio::test]
async fn signature_ownership_defaults_sanitization_and_persistence() {
    let temp = tempfile::tempdir().unwrap();
    let paths = Paths::for_tests(temp.path());
    let core = Core::start(paths.clone()).await.unwrap();
    core.db.write(|conn| {
        conn.execute_batch("INSERT INTO accounts(id,email,provider,auth_kind,username,incoming_host,incoming_port,smtp_host,smtp_port,created_at,mail_protocol,settings_json) VALUES (1,'alice@example.org','generic','password','alice','imap.example.org',993,'smtp.example.org',465,0,'imap','{\"connection\":{\"incomingSecurity\":\"tls\",\"smtpSecurity\":\"tls\"}}'),(2,'bob@example.org','generic','password','bob','imap.example.org',993,'smtp.example.org',465,0,'imap','{\"connection\":{\"incomingSecurity\":\"tls\",\"smtpSecurity\":\"tls\"}}')")?;
        Ok(())
    }).await.unwrap();
    let saved = core
        .save_signature(Signature {
            id: String::new(),
            account_id: 1,
            name: " Work ".into(),
            html: "<b>Alice</b><script>alert(1)</script><img src='https://example.org/tracker'>"
                .into(),
        })
        .await
        .unwrap();
    assert_eq!(saved.name, "Work");
    assert!(!saved.html.contains("script"));
    assert!(!saved.html.contains("img"));
    assert!(saved.html.contains("<b>Alice</b>"));
    let defaults = SignatureDefaults {
        new_id: Some(saved.id.clone()),
        reply_id: Some(saved.id.clone()),
    };
    core.set_signature_defaults(1, defaults.clone())
        .await
        .unwrap();
    assert!(core.set_signature_defaults(2, defaults).await.is_err());
    assert!(
        core.save_signature(Signature {
            account_id: 2,
            ..saved.clone()
        })
        .await
        .is_err()
    );
    core.delete_signature(2, saved.id.clone()).await.unwrap();
    assert_eq!(core.get_settings().await.unwrap().signature_list.len(), 1);
    drop(core);
    let core = Core::start(paths).await.unwrap();
    let settings = core.get_settings().await.unwrap();
    assert_eq!(
        settings.signature_defaults["1"].new_id,
        Some(saved.id.clone())
    );
    assert_eq!(settings.signature_list[0].html, saved.html);
    core.delete_signature(1, saved.id).await.unwrap();
    let settings = core.get_settings().await.unwrap();
    assert!(settings.signature_list.is_empty());
    assert!(settings.signature_defaults["1"].new_id.is_none());
    assert!(settings.signature_defaults["1"].reply_id.is_none());
    let old = core
        .db
        .read(|conn| repo::accounts::get_config(conn, 1))
        .await
        .unwrap()
        .unwrap();
    assert!(!old.settings.security.enabled());
}

#[tokio::test]
async fn protected_drafts_stay_local_and_queued_policy_cannot_downgrade() {
    use flectar_mail_core::{
        mail_security::{MailSecurity, protect_draft},
        models::{Address, SaveDraftArgs},
    };
    let temp = tempfile::tempdir().unwrap();
    let core = Core::start(Paths::for_tests(temp.path())).await.unwrap();
    let policy = MailSecurity {
        require_encryption: true,
        signing_fingerprint: "INVALID-IMPORTED-FINGERPRINT".into(),
        ..Default::default()
    };
    let stored = policy.clone();
    core.db.write(move |conn| {
        conn.execute_batch("INSERT INTO accounts(id,email,provider,auth_kind,username,incoming_host,incoming_port,smtp_host,smtp_port,created_at,mail_protocol,settings_json) VALUES(1,'alice@example.org','gmail','oauth2','alice','imap.example.org',993,'smtp.example.org',465,0,'gmail','{\"connection\":{\"incomingSecurity\":\"tls\",\"smtpSecurity\":\"tls\"}}')")?;
        let mut config = repo::accounts::get_config(conn, 1)?.unwrap(); config.settings.security = stored;
        repo::accounts::set_settings(conn, 1, &config.settings)
    }).await.unwrap();
    let draft = core
        .save_draft(SaveDraftArgs {
            draft_id: None,
            account_id: 1,
            from: None,
            to: vec![Address {
                name: None,
                email: "bob@example.org".into(),
            }],
            cc: vec![],
            bcc: vec![],
            subject: "Private".into(),
            body_text: "Local only".into(),
            body_html: None,
            mode: "new".into(),
            in_reply_to_message_id: None,
            in_reply_to_header: None,
            attachments: vec![],
            request_read_receipt: false,
            importance: Default::default(),
        })
        .await
        .unwrap();
    let pending: i64 = core.db.read(move |conn| Ok(conn.query_row("SELECT COUNT(*) FROM pending_actions WHERE message_id=?1 AND kind='save_draft' AND state='pending'", [draft], |r| r.get(0))?)).await.unwrap();
    assert_eq!(pending, 0);
    // Pin protected intent then turn the account default off. Dispatch must
    // still reject the invalid imported fingerprint before invoking GnuPG,
    // instead of returning plaintext or touching the user's keyring.
    core.db
        .write(move |conn| {
            repo::actions::enqueue(
                conn,
                1,
                "send",
                Some(draft),
                None,
                &serde_json::json!({"draftId":draft,"mailSecurity":policy}),
                None,
            )?;
            let mut config = repo::accounts::get_config(conn, 1)?.unwrap();
            config.settings.security = Default::default();
            repo::accounts::set_settings(conn, 1, &config.settings)
        })
        .await
        .unwrap();
    let result = protect_draft(
        &core.db,
        1,
        draft,
        b"From: alice@example.org\r\nContent-Type: text/plain\r\n\r\nPrivate".to_vec(),
        vec![],
    )
    .await;
    assert!(result.is_err());
}

#[tokio::test]
async fn smime_identity_drafts_isolation_removal_and_cert_collection() {
    use flectar_mail_core::{
        mail_security::{MailSecurity, SmimeIdentitySecurity, SmimeSecurity, protect_draft},
        models::{Address, SaveDraftArgs},
    };
    let temp = tempfile::tempdir().unwrap();
    let core = Core::start(Paths::for_tests(temp.path())).await.unwrap();
    core.db
        .write(|conn| {
            conn.execute_batch("INSERT INTO accounts(id,email,provider,auth_kind,username,incoming_host,incoming_port,smtp_host,smtp_port,created_at,mail_protocol,settings_json) VALUES(1,'alice@example.org','generic','password','alice','imap.example.org',993,'smtp.example.org',465,0,'imap','{\"connection\":{\"incomingSecurity\":\"tls\",\"smtpSecurity\":\"tls\"}}')")?;
            Ok(())
        })
        .await
        .unwrap();
    core.save_sender_identity(1, "corp@example.org".into(), Some("Corp".into()), None)
        .await
        .unwrap();
    core.save_sender_identity(1, "alias@example.org".into(), Some("Alias".into()), None)
        .await
        .unwrap();
    // Switch to a draft-uploading protocol so plain_draft enqueues save_draft
    // while corp@example.org's S/MIME policy keeps protected_draft local.
    core.db
        .write(|conn| {
            conn.execute("UPDATE accounts SET provider='gmail', auth_kind='oauth2', mail_protocol='gmail' WHERE id=1", [])?;
            Ok(())
        })
        .await
        .unwrap();

    let bad_smime = SmimeIdentitySecurity {
        certificate_fingerprint: "INVALID-CERT-FINGERPRINT".into(),
        encryption_certificate_fingerprint: String::new(),
        sign_by_default: false,
        require_encryption: true,
    };
    let mut policy = MailSecurity::default();
    policy
        .smime
        .identities
        .insert("corp@example.org".into(), bad_smime);
    let stored = policy.clone();
    core.db
        .write(move |conn| {
            let mut config = repo::accounts::get_config(conn, 1)?.unwrap();
            config.settings.security = stored;
            repo::accounts::set_settings(conn, 1, &config.settings)
        })
        .await
        .unwrap();

    let protected_draft = core
        .save_draft(SaveDraftArgs {
            draft_id: None,
            account_id: 1,
            from: Some(Address {
                name: None,
                email: "corp@example.org".into(),
            }),
            to: vec![Address {
                name: None,
                email: "bob@example.org".into(),
            }],
            cc: vec![],
            bcc: vec![],
            subject: "Protected".into(),
            body_text: "Stay local".into(),
            body_html: None,
            mode: "new".into(),
            in_reply_to_message_id: None,
            in_reply_to_header: None,
            attachments: vec![],
            request_read_receipt: false,
            importance: Default::default(),
        })
        .await
        .unwrap();
    let protected_pending: i64 = core
        .db
        .read(move |conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM pending_actions WHERE message_id=?1 AND kind='save_draft' AND state='pending'",
                [protected_draft],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(protected_pending, 0);

    let plain_draft = core
        .save_draft(SaveDraftArgs {
            draft_id: None,
            account_id: 1,
            from: Some(Address {
                name: None,
                email: "alias@example.org".into(),
            }),
            to: vec![Address {
                name: None,
                email: "bob@example.org".into(),
            }],
            cc: vec![],
            bcc: vec![],
            subject: "Plain".into(),
            body_text: "Sync allowed".into(),
            body_html: None,
            mode: "new".into(),
            in_reply_to_message_id: None,
            in_reply_to_header: None,
            attachments: vec![],
            request_read_receipt: false,
            importance: Default::default(),
        })
        .await
        .unwrap();
    let plain_pending: i64 = core
        .db
        .read(move |conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM pending_actions WHERE message_id=?1 AND kind='save_draft' AND state='pending'",
                [plain_draft],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(plain_pending, 1);

    // Pin queued S/MIME policy, then disable account defaults; dispatch must still fail closed.
    core.db
        .write(move |conn| {
            repo::actions::enqueue(
                conn,
                1,
                "send",
                Some(protected_draft),
                None,
                &serde_json::json!({"draftId":protected_draft,"mailSecurity":policy}),
                None,
            )?;
            let mut config = repo::accounts::get_config(conn, 1)?.unwrap();
            config.settings.security.smime.identities.insert(
                "corp@example.org".into(),
                SmimeIdentitySecurity {
                    certificate_fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
                    encryption_certificate_fingerprint: String::new(),
                    sign_by_default: true,
                    require_encryption: false,
                },
            );
            repo::accounts::set_settings(conn, 1, &config.settings)
        })
        .await
        .unwrap();
    let result = protect_draft(
        &core.db,
        1,
        protected_draft,
        b"From: corp@example.org\r\nContent-Type: text/plain\r\n\r\nProtected".to_vec(),
        vec![],
    )
    .await;
    assert!(result.is_err());

    // Removing the sender identity removes its S/MIME entry.
    core.remove_sender_identity(1, "corp@example.org".into())
        .await
        .unwrap();
    let config = core
        .db
        .read(|conn| repo::accounts::get_config(conn, 1))
        .await
        .unwrap()
        .unwrap();
    assert!(
        !config
            .settings
            .security
            .smime
            .identities
            .contains_key("corp@example.org")
    );

    // Collected recipient certificates persist and enforce the 500-entry cap.
    let mut smime = SmimeSecurity::default();
    for i in 0..500 {
        smime
            .recipient_certificates
            .insert(format!("user{i}@example.org"), format!("{i:040X}"));
    }
    core.db
        .write(move |conn| {
            let mut config = repo::accounts::get_config(conn, 1)?.unwrap();
            config.settings.security.smime = smime;
            repo::accounts::set_settings(conn, 1, &config.settings)
        })
        .await
        .unwrap();
    let fpr = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string();
    assert!(
        core.record_collected_smime_cert(1, "user0@example.org".into(), fpr.clone())
            .await
            .unwrap()
    );
    let stored = core
        .db
        .read(|conn| repo::accounts::get_config(conn, 1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored
            .settings
            .security
            .smime
            .recipient_certificates
            .get("user0@example.org")
            .map(String::as_str),
        Some(fpr.as_str())
    );
    assert!(
        !core
            .record_collected_smime_cert(
                1,
                "overflow@example.org".into(),
                "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into(),
            )
            .await
            .unwrap()
    );
    let after_overflow = core
        .db
        .read(|conn| repo::accounts::get_config(conn, 1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after_overflow
            .settings
            .security
            .smime
            .recipient_certificates
            .len(),
        500
    );
    assert!(
        !after_overflow
            .settings
            .security
            .smime
            .recipient_certificates
            .contains_key("overflow@example.org")
    );
}
