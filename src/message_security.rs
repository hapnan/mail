//! Unified reading-pane security indicator & inline in-memory decrypted
//! rendering for S/MIME and OpenPGP.
//!
//! Plaintext isolation contract:
//! - Decrypted HTML, plain text, raw MIME, and extracted attachments live ONLY
//!   in memory for the single currently selected message.
//! - They are never written to SQLite, FTS, or the mail attachment cache.
//! - Remote images are unconditionally disabled for decrypted messages.
//! - Decrypted buffers are zeroized and dropped on message change, folder
//!   change, tab switch, or window close.

use super::*;
use chrono::{DateTime, Utc};
use flectar_mail_core::{
    Core,
    mail_security::{
        CertificateTrustState, EncryptionState, InMemoryAttachment, OpenedMessage,
        SecurityProtocol, SignatureState,
    },
};
use std::sync::Arc;

struct Env {
    app: slint::Weak<AppWindow>,
    state: Rc<RefCell<InboxState>>,
    runtime: tokio::runtime::Handle,
    documents: Arc<dyn crate::documents::DocumentProvider>,
}

#[derive(Default)]
struct OpenSecurity {
    message_id: Option<i64>,
    generation: u64,
    opened: Option<OpenedMessage>,
}

impl OpenSecurity {
    fn wipe(&mut self) {
        if let Some(mut opened) = self.opened.take() {
            opened.mime.fill(0);
            for att in &mut opened.attachments {
                att.bytes.fill(0);
            }
        }
    }
}

pub(super) struct DecryptedView {
    pub html: Option<String>,
    pub text: String,
    pub was_encrypted: bool,
    pub attachments: Vec<InMemoryAttachment>,
}

thread_local! {
    static ENV: RefCell<Option<Env>> = const { RefCell::new(None) };
    static OPEN: RefCell<OpenSecurity> = RefCell::new(OpenSecurity::default());
}

fn core(state: &Rc<RefCell<InboxState>>) -> Option<Arc<Core>> {
    state.borrow().core.as_ref().map(|core| core.file_core())
}

fn reset_ui(app: &AppWindow) {
    let ui = app.global::<MessageSecurity>();
    ui.set_visible(false);
    ui.set_busy(false);
    ui.set_expanded(false);
    ui.set_protocol("".into());
    ui.set_severity("neutral".into());
    ui.set_summary("".into());
    ui.set_encryption_text("".into());
    ui.set_signature_text("".into());
    ui.set_signer_name("".into());
    ui.set_signer_org("".into());
    ui.set_signer_email("".into());
    ui.set_issuer_name("".into());
    ui.set_fingerprint("".into());
    ui.set_validity_window("".into());
    ui.set_from_matches(true);
    ui.set_warning_text("".into());
    ui.set_decrypted_inline(false);
    ui.set_can_decrypt(false);
    ui.set_can_export(false);
    ui.set_certificate_id(-1);
    ui.set_can_trust(false);
    ui.set_can_distrust(false);
}

fn protocol_label(proto: SecurityProtocol) -> &'static str {
    match proto {
        SecurityProtocol::None => "",
        SecurityProtocol::Smime => "S/MIME",
        SecurityProtocol::OpenPgp => "OpenPGP",
    }
}

fn format_date(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

fn apply_status(app: &AppWindow, opened: &OpenedMessage) {
    let status = &opened.security;
    let ui = app.global::<MessageSecurity>();
    ui.set_visible(true);
    ui.set_busy(false);
    ui.set_protocol(protocol_label(status.protocol).into());

    let severity = match (&status.encryption, &status.signature) {
        (EncryptionState::Failed(_), _) | (_, SignatureState::Invalid(_)) => "error",
        (_, SignatureState::ValidEmailMismatch)
        | (_, SignatureState::ValidExpired)
        | (_, SignatureState::ValidUntrusted)
        | (_, SignatureState::ValidUnknownSigner) => "warning",
        (EncryptionState::Encrypted, _) => "locked",
        (EncryptionState::Decrypted, SignatureState::ValidTrusted)
        | (EncryptionState::None, SignatureState::ValidTrusted)
        | (EncryptionState::Decrypted, SignatureState::None) => "ok",
        _ => "neutral",
    };
    ui.set_severity(severity.into());

    let encryption_text = match &status.encryption {
        EncryptionState::None => "Not encrypted",
        EncryptionState::Decrypted => "Encrypted (decrypted in memory)",
        EncryptionState::Encrypted => "Encrypted (unlock required)",
        EncryptionState::Failed(_) => "Encrypted (could not decrypt)",
    };
    ui.set_encryption_text(encryption_text.into());

    let signature_text = match &status.signature {
        SignatureState::None => "Not signed",
        SignatureState::ValidTrusted => "Valid signature (trusted)",
        SignatureState::ValidUntrusted => "Valid signature (untrusted certificate)",
        SignatureState::ValidExpired => "Valid signature (certificate expired or not yet valid)",
        SignatureState::ValidEmailMismatch => "Valid signature (does not match From address)",
        SignatureState::ValidUnknownSigner => "Signature from unknown key or certificate",
        SignatureState::Invalid(_) => "Invalid signature (message may have been altered)",
    };
    ui.set_signature_text(signature_text.into());

    let mut warnings = Vec::new();
    if let EncryptionState::Failed(reason) = &status.encryption
        && !reason.trim().is_empty()
    {
        warnings.push(reason.trim().to_owned());
    }
    if let SignatureState::Invalid(reason) = &status.signature
        && !reason.trim().is_empty()
    {
        warnings.push(reason.trim().to_owned());
    }

    if let Some(signer) = &status.signer {
        ui.set_signer_name(signer.name.clone().into());
        ui.set_signer_org(signer.organization.clone().into());
        ui.set_signer_email(signer.email.clone().into());
        ui.set_issuer_name(signer.issuer_cn.clone().into());
        ui.set_fingerprint(signer.fingerprint.clone().into());
        let validity = match (signer.not_before, signer.not_after) {
            (Some(nb), Some(na)) => format!("{} to {}", format_date(nb), format_date(na)),
            _ => String::new(),
        };
        ui.set_validity_window(validity.into());
        ui.set_from_matches(!matches!(
            status.signature,
            SignatureState::ValidEmailMismatch
        ));
        if !signer.detail.trim().is_empty() {
            warnings.push(signer.detail.trim().to_owned());
        }
        if let Some(cert_id) = signer.certificate_id.and_then(|id| i32::try_from(id).ok())
            && status.protocol == SecurityProtocol::Smime
        {
            ui.set_certificate_id(cert_id);
            ui.set_can_trust(signer.trust_state != CertificateTrustState::Trusted);
            ui.set_can_distrust(signer.trust_state != CertificateTrustState::Distrusted);
        } else {
            ui.set_certificate_id(-1);
            ui.set_can_trust(false);
            ui.set_can_distrust(false);
        }
    } else {
        ui.set_signer_name("".into());
        ui.set_signer_org("".into());
        ui.set_signer_email("".into());
        ui.set_issuer_name("".into());
        ui.set_fingerprint("".into());
        ui.set_validity_window("".into());
        ui.set_from_matches(true);
        ui.set_certificate_id(-1);
        ui.set_can_trust(false);
        ui.set_can_distrust(false);
    }

    let summary = if !status.summary.trim().is_empty() {
        status.summary.clone()
    } else if !opened.status.trim().is_empty() {
        opened.status.clone()
    } else {
        format!("{encryption_text} · {signature_text}")
    };
    ui.set_summary(summary.into());
    ui.set_warning_text(warnings.join(" ").into());

    let decrypted_inline = status.encryption == EncryptionState::Decrypted;
    ui.set_decrypted_inline(decrypted_inline);
    ui.set_can_decrypt(
        status.requires_unlock
            || matches!(
                status.encryption,
                EncryptionState::Encrypted | EncryptionState::Failed(_)
            ),
    );
    ui.set_can_export(decrypted_inline && !opened.mime.is_empty());
}

/// Wipe all in-memory decrypted message content and hide the security banner.
pub(super) fn clear(app: &AppWindow) {
    let had_decrypted = OPEN.with_borrow_mut(|open| {
        open.generation = open.generation.wrapping_add(1);
        open.message_id = None;
        let was_dec = open
            .opened
            .as_ref()
            .is_some_and(|o| o.security.encryption == EncryptionState::Decrypted);
        open.wipe();
        was_dec
    });
    crate::attachment_controller::clear_in_memory();
    if had_decrypted {
        app.set_selected_source("".into());
        app.set_selected_plain_text("".into());
        app.set_selected_text("".into());
        app.global::<EmailReader>().set_authored_text("".into());
        app.set_email_tiles(ModelRc::default());
        app.set_email_links(ModelRc::default());
        app.global::<EmailReader>().set_items(ModelRc::default());
        app.global::<EmailReader>().set_images(ModelRc::default());
    }
    reset_ui(app);
}

/// If `message_id` is the currently active message and holds unwrapped
/// in-memory decrypted or opaque-signed content, return it for inline rendering.
pub(super) fn decrypted_view(
    message_id: i64,
    stored_has_body: bool,
) -> Option<DecryptedView> {
    OPEN.with_borrow(|open| {
        if open.message_id != Some(message_id) {
            return None;
        }
        let opened = open.opened.as_ref()?;
        let was_encrypted = opened.security.encryption == EncryptionState::Decrypted;
        let opaque_unwrapped = !stored_has_body
            && (opened.html.is_some()
                || !opened.text.trim().is_empty()
                || !opened.attachments.is_empty());
        if !was_encrypted && !opaque_unwrapped {
            return None;
        }
        Some(DecryptedView {
            html: opened.html.clone(),
            text: opened.text.clone(),
            was_encrypted,
            attachments: opened.attachments.clone(),
        })
    })
}

/// True when `message_id` is known to be end-to-end encrypted (decrypted or locked).
pub(super) fn is_encrypted(message_id: i64) -> bool {
    OPEN.with_borrow(|open| {
        open.message_id == Some(message_id)
            && open.opened.as_ref().is_some_and(|opened| {
                opened.security.encryption != EncryptionState::None
            })
    })
}

/// Protocol and decrypted text/HTML when replying to or forwarding an encrypted
/// message currently open in the reading pane.
pub(super) fn active_encrypted_context(
    message_id: i64,
) -> Option<(SecurityProtocol, Option<String>, String)> {
    OPEN.with_borrow(|open| {
        if open.message_id != Some(message_id) {
            return None;
        }
        let opened = open.opened.as_ref()?;
        if opened.security.encryption == EncryptionState::None {
            return None;
        }
        Some((
            opened.security.protocol,
            opened.html.clone(),
            opened.text.clone(),
        ))
    })
}

/// Called from `apply_email` whenever the reading pane shows a message.
pub(super) fn project(app: &AppWindow, message: &MailMessage) {
    let id = i64::from(message.id);
    if id <= 0 {
        clear(app);
        return;
    }
    let already_open = OPEN.with_borrow(|open| open.message_id == Some(id));
    if already_open {
        return;
    }

    let expected = OPEN.with_borrow_mut(|open| {
        open.generation = open.generation.wrapping_add(1);
        open.message_id = Some(id);
        open.wipe();
        open.generation
    });
    crate::attachment_controller::clear_in_memory();
    reset_ui(app);

    let Some((runtime, core)) = ENV.with_borrow(|env| {
        let env = env.as_ref()?;
        let core = core(&env.state)?;
        Some((env.runtime.clone(), core))
    }) else {
        return;
    };

    let task = runtime.spawn(async move {
        let hint = core
            .message_crypto_hint(id)
            .await
            .map_err(|e| e.to_string())?;
        let Some(proto) = hint else {
            return Ok(None);
        };
        let opened = core
            .open_protected_message(id, false)
            .await
            .map_err(|e| e.to_string());
        Ok::<Option<(SecurityProtocol, std::result::Result<OpenedMessage, String>)>, String>(Some(
            (proto, opened),
        ))
    });
    let abort = task.abort_handle();
    if slint::spawn_local(async move {
        let result = task.await.unwrap_or_else(|e| Err(e.to_string()));
        let still_current =
            OPEN.with_borrow(|open| open.message_id == Some(id) && open.generation == expected);
        if !still_current {
            return;
        }
        let Some((app, state, runtime)) = ENV.with_borrow(|env| {
            let env = env.as_ref()?;
            Some((env.app.upgrade()?, env.state.clone(), env.runtime.clone()))
        }) else {
            return;
        };
        match result {
            Ok(Some((_proto, Ok(opened)))) => {
                let needs_rerender = opened.security.encryption == EncryptionState::Decrypted
                    || opened.html.is_some()
                    || !opened.attachments.is_empty();
                apply_status(&app, &opened);
                OPEN.with_borrow_mut(|open| {
                    open.wipe();
                    open.opened = Some(opened);
                });
                if needs_rerender {
                    let _ = mail_view_model::render_current(&app, &state, &runtime);
                }
            }
            Ok(Some((proto, Err(error)))) => {
                let ui = app.global::<MessageSecurity>();
                ui.set_visible(true);
                ui.set_busy(false);
                ui.set_protocol(protocol_label(proto).into());
                ui.set_severity("error".into());
                ui.set_summary(error.clone().into());
                ui.set_warning_text(error.into());
                ui.set_can_decrypt(true);
            }
            Ok(None) => {
                reset_ui(&app);
            }
            Err(error) => {
                let ui = app.global::<MessageSecurity>();
                ui.set_visible(true);
                ui.set_busy(false);
                ui.set_severity("error".into());
                ui.set_summary(error.clone().into());
                ui.set_warning_text(error.into());
                ui.set_can_decrypt(true);
            }
        }
    })
    .is_err()
    {
        abort.abort();
    }
}

fn trigger_open(allow_interactive: bool) {
    let Some((app, state, runtime, core)) = ENV.with_borrow(|env| {
        let env = env.as_ref()?;
        let app = env.app.upgrade()?;
        let core = core(&env.state)?;
        Some((app, env.state.clone(), env.runtime.clone(), core))
    }) else {
        return;
    };

    // Always target the expanded conversation message when viewing a thread.
    let message_id = {
        let st = state.borrow();
        let expanded = st
            .conversation_messages
            .get(st.conversation_selected_index)
            .map(|m| i64::from(m.id));
        expanded.or_else(|| {
            let reader_id = i64::from(app.global::<EmailReader>().get_message_id());
            (reader_id > 0).then_some(reader_id)
        })
    };
    let Some(id) = message_id else {
        return;
    };

    let expected = OPEN.with_borrow_mut(|open| {
        open.generation = open.generation.wrapping_add(1);
        open.message_id = Some(id);
        open.wipe();
        open.generation
    });
    let ui = app.global::<MessageSecurity>();
    ui.set_visible(true);
    ui.set_busy(true);

    let task = runtime.spawn(async move {
        let hint = core.message_crypto_hint(id).await.ok().flatten();
        let opened = core
            .open_protected_message(id, allow_interactive)
            .await
            .map_err(|e| e.to_string());
        (hint, opened)
    });
    let abort = task.abort_handle();
    if slint::spawn_local(async move {
        let (hint, result) = match task.await {
            Ok(pair) => pair,
            Err(e) => (None, Err(e.to_string())),
        };
        let still_current =
            OPEN.with_borrow(|open| open.message_id == Some(id) && open.generation == expected);
        if !still_current {
            return;
        }
        match result {
            Ok(opened) => {
                let needs_rerender = opened.security.encryption == EncryptionState::Decrypted
                    || opened.html.is_some()
                    || !opened.attachments.is_empty();
                apply_status(&app, &opened);
                if opened.security.protocol == SecurityProtocol::None {
                    app.global::<MessageSecurity>().set_expanded(true);
                }
                OPEN.with_borrow_mut(|open| {
                    open.wipe();
                    open.opened = Some(opened);
                });
                if needs_rerender {
                    let _ = mail_view_model::render_current(&app, &state, &runtime);
                }
            }
            Err(error) => {
                let ui = app.global::<MessageSecurity>();
                ui.set_visible(true);
                ui.set_busy(false);
                if let Some(proto) = hint {
                    ui.set_protocol(protocol_label(proto).into());
                }
                ui.set_severity("error".into());
                ui.set_summary("Message security check failed".into());
                ui.set_warning_text(error.into());
                ui.set_can_decrypt(true);
                ui.set_expanded(true);
            }
        }
    })
    .is_err()
    {
        abort.abort();
    }
}

fn update_certificate_trust(trust_state: CertificateTrustState) {
    let Some((app, runtime, core)) = ENV.with_borrow(|env| {
        let env = env.as_ref()?;
        let app = env.app.upgrade()?;
        let core = core(&env.state)?;
        Some((app, env.runtime.clone(), core))
    }) else {
        return;
    };
    let cert_id = i64::from(app.global::<MessageSecurity>().get_certificate_id());
    if cert_id <= 0 {
        return;
    }
    let ui = app.global::<MessageSecurity>();
    ui.set_busy(true);
    let task = runtime.spawn(async move {
        core.set_smime_certificate_trust(cert_id, trust_state)
            .await
            .map_err(|e| e.to_string())
    });
    let abort = task.abort_handle();
    if slint::spawn_local(async move {
        match task.await.unwrap_or_else(|e| Err(e.to_string())) {
            Ok(()) => trigger_open(false),
            Err(error) => {
                let ui = app.global::<MessageSecurity>();
                ui.set_busy(false);
                ui.set_warning_text(error.into());
            }
        }
    })
    .is_err()
    {
        abort.abort();
    }
}

pub(super) fn install(
    app: &AppWindow,
    state: &Rc<RefCell<InboxState>>,
    runtime: &tokio::runtime::Handle,
    documents: Arc<dyn crate::documents::DocumentProvider>,
) {
    ENV.set(Some(Env {
        app: app.as_weak(),
        state: Rc::clone(state),
        runtime: runtime.clone(),
        documents,
    }));

    let ui = app.global::<MessageSecurity>();
    ui.on_decrypt(|| {
        trigger_open(true);
    });
    ui.on_trust_certificate(|| {
        update_certificate_trust(CertificateTrustState::Trusted);
    });
    ui.on_distrust_certificate(|| {
        update_certificate_trust(CertificateTrustState::Distrusted);
    });
    ui.on_export_decrypted(|| {
        let Some((app, runtime, documents, core)) = ENV.with_borrow(|env| {
            let env = env.as_ref()?;
            let app = env.app.upgrade()?;
            let core = core(&env.state)?;
            Some((app, env.runtime.clone(), env.documents.clone(), core))
        }) else {
            return;
        };
        let bytes = OPEN.with_borrow(|open| {
            open.opened
                .as_ref()
                .map(|m| m.mime.clone())
                .unwrap_or_default()
        });
        if bytes.is_empty() {
            return;
        }
        let request: crate::documents::DocumentFuture<bool> = Box::pin(async move {
            let mut bytes = bytes;
            let dialog = crate::documents::download_dialog_for(&core).await;
            let temp = tempfile::Builder::new()
                .prefix("flectar-decrypted-")
                .suffix(".eml")
                .tempfile()
                .map_err(|e| e.to_string())?;
            let path = temp.path().to_path_buf();
            tokio::fs::write(&path, &bytes)
                .await
                .map_err(|e| e.to_string())?;
            bytes.fill(0);
            let res = documents
                .export_with(path, "decrypted-message.eml".into(), dialog)
                .await;
            drop(temp);
            res
        });
        let weak = app.as_weak();
        crate::documents::run_request(&runtime, request, move |result| {
            if let Err(error) = result
                && let Some(app) = weak.upgrade()
            {
                app.global::<MessageSecurity>().set_warning_text(error.into());
                app.global::<MessageSecurity>().set_expanded(true);
            }
        });
    });
}
