-- S/MIME public certificates, email bindings, and per-draft security overrides.
-- Private keys never enter SQLite; they live in the sealed private key vault.
CREATE TABLE smime_certificates (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256_fpr        TEXT NOT NULL UNIQUE,
    sha1_fpr          TEXT NOT NULL,
    der               BLOB NOT NULL,
    subject_cn        TEXT NOT NULL DEFAULT '',
    subject_org       TEXT NOT NULL DEFAULT '',
    subject_dn        TEXT NOT NULL DEFAULT '',
    issuer_cn         TEXT NOT NULL DEFAULT '',
    issuer_dn         TEXT NOT NULL DEFAULT '',
    serial_hex        TEXT NOT NULL,
    not_before        INTEGER NOT NULL,
    not_after         INTEGER NOT NULL,
    can_sign          INTEGER NOT NULL DEFAULT 0,
    can_encrypt       INTEGER NOT NULL DEFAULT 0,
    is_ca             INTEGER NOT NULL DEFAULT 0,
    is_personal       INTEGER NOT NULL DEFAULT 0,
    source            TEXT NOT NULL,
    trust_state       TEXT NOT NULL DEFAULT 'default',
    first_seen_at     INTEGER NOT NULL,
    last_seen_at      INTEGER NOT NULL,
    source_message_id INTEGER REFERENCES messages(id) ON DELETE SET NULL
);

CREATE TABLE smime_cert_emails (
    cert_id INTEGER NOT NULL REFERENCES smime_certificates(id) ON DELETE CASCADE,
    email   TEXT NOT NULL COLLATE NOCASE,
    PRIMARY KEY (cert_id, email)
);

CREATE INDEX idx_smime_cert_emails_email ON smime_cert_emails(email COLLATE NOCASE);
CREATE INDEX idx_smime_certs_personal ON smime_certificates(is_personal) WHERE is_personal = 1;
CREATE INDEX idx_smime_certs_ca ON smime_certificates(is_ca) WHERE is_ca = 1;

ALTER TABLE drafts_meta ADD COLUMN security_protocol TEXT;
ALTER TABLE drafts_meta ADD COLUMN security_sign INTEGER;
ALTER TABLE drafts_meta ADD COLUMN security_encrypt INTEGER;
