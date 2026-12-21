-- yuan-xmpp v0.1.0 PostgreSQL 19.0 Zero-Trust Schema
-- Integrates Taiwan Wildlife Zero-Trust Trilogy:
--   #20 hufu (台灣狐蝠)       — Hybrid PQC at-rest sealing & blind indexing
--   #21 daguanjiu (大冠鷲)    — Hybrid PQC CA, CRL, anti-impersonation directives, M-of-N multisig, audit chain
--   #22 heichiyuan (黑翅鳶) — PQ Double Ratchet, Group Sender Keys, anti-replay window, BLAKE3 transcript chain

CREATE EXTENSION IF NOT EXISTS hufu;
CREATE EXTENSION IF NOT EXISTS daguanjiu;
CREATE EXTENSION IF NOT EXISTS heichiyuan;

CREATE TABLE IF NOT EXISTS zt_ca_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    ca_org TEXT NOT NULL,
    ca_pk TEXT NOT NULL,
    crl_json JSONB,
    storage_kem_pk TEXT NOT NULL,
    storage_kem_sk TEXT NOT NULL,
    blind_idx_key_b64 TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS zt_users (
    jid TEXT PRIMARY KEY,
    jid_blind_index TEXT NOT NULL UNIQUE,
    subject_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL,
    dept TEXT NOT NULL,
    cert_serial TEXT NOT NULL,
    cert_json JSONB NOT NULL,
    prekey_bundle_json JSONB,
    status TEXT NOT NULL DEFAULT 'active',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS zt_rooms (
    room_jid TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    current_epoch INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS zt_room_members (
    room_jid TEXT NOT NULL REFERENCES zt_rooms(room_jid) ON DELETE CASCADE,
    member_jid TEXT NOT NULL,
    joined_epoch INTEGER NOT NULL DEFAULT 1,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    PRIMARY KEY (room_jid, member_jid)
);

CREATE TABLE IF NOT EXISTS zt_replay_windows (
    session_key TEXT PRIMARY KEY,
    window_state JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS zt_messages (
    id BIGSERIAL PRIMARY KEY,
    stanza_id TEXT NOT NULL,
    conv_key TEXT NOT NULL,
    from_jid TEXT NOT NULL,
    to_jid TEXT NOT NULL,
    msg_type TEXT NOT NULL,
    ext_kind TEXT NOT NULL,
    sealed_envelope TEXT NOT NULL,
    frame_digest TEXT NOT NULL,
    prev_transcript_hash TEXT NOT NULL,
    transcript_hash TEXT NOT NULL,
    delivered BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_zt_messages_conv_id ON zt_messages (conv_key, id);
CREATE INDEX IF NOT EXISTS idx_zt_messages_to_undelivered ON zt_messages (to_jid, delivered) WHERE delivered = FALSE;

CREATE TABLE IF NOT EXISTS zt_directives (
    id BIGSERIAL PRIMARY KEY,
    stanza_id TEXT NOT NULL,
    from_jid TEXT NOT NULL,
    to_jid TEXT NOT NULL,
    action TEXT NOT NULL,
    nonce TEXT NOT NULL,
    verified BOOLEAN NOT NULL,
    reason TEXT NOT NULL,
    directive_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS zt_multisig_proposals (
    proposal_id TEXT PRIMARY KEY,
    proposal_json JSONB NOT NULL,
    approvals_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL DEFAULT 'pending',
    verdict_json JSONB,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS zt_audit_log (
    id BIGSERIAL PRIMARY KEY,
    event_type TEXT NOT NULL,
    actor_jid TEXT NOT NULL,
    record_json JSONB NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
