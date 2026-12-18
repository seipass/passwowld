-- Passwowld Initial PostgreSQL Schema (v1)
-- Zero-Knowledge: server stores ONLY opaque authentication records and AEAD ciphertexts.
-- PostgreSQL-only by design.

CREATE SEQUENCE global_sync_seq AS BIGINT START WITH 1 INCREMENT BY 1;

CREATE TABLE accounts (
    id                      UUID PRIMARY KEY,
    email_normalized        TEXT NOT NULL UNIQUE,
    account_salt            BYTEA NOT NULL CHECK (octet_length(account_salt) = 16),
    argon2_memory_kib       INTEGER NOT NULL,
    argon2_iterations       INTEGER NOT NULL,
    argon2_parallelism      INTEGER NOT NULL,
    opaque_password_file    BYTEA NOT NULL,
    wrapped_account_key     BYTEA NOT NULL,
    account_key_version     INTEGER NOT NULL DEFAULT 1,
    identity_x25519_pub     BYTEA NOT NULL,
    identity_ed25519_pub    BYTEA NOT NULL,
    wrapped_identity_priv   BYTEA NOT NULL,
    totp_2fa_enabled        BOOLEAN NOT NULL DEFAULT FALSE,
    totp_2fa_secret_enc     BYTEA,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE sessions (
    id                      UUID PRIMARY KEY,
    account_id              UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    device_name             TEXT NOT NULL,
    refresh_token_hash      BYTEA NOT NULL UNIQUE,
    token_family_id         UUID NOT NULL,
    revoked_at              TIMESTAMPTZ,
    expires_at              TIMESTAMPTZ NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_sessions_account_id ON sessions(account_id);
CREATE INDEX idx_sessions_token_family ON sessions(token_family_id);

CREATE TABLE vaults (
    id                      UUID PRIMARY KEY,
    owner_account_id        UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    key_version             INTEGER NOT NULL DEFAULT 1,
    ciphertext              BYTEA NOT NULL,
    revision                BIGINT NOT NULL DEFAULT 1,
    sync_seq                BIGINT NOT NULL DEFAULT nextval('global_sync_seq'),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at              TIMESTAMPTZ
);
CREATE INDEX idx_vaults_owner_sync ON vaults(owner_account_id, sync_seq);

CREATE TABLE vault_members (
    vault_id                UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    account_id              UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    role                    TEXT NOT NULL CHECK (role IN ('owner', 'editor', 'viewer')),
    wrapped_vault_key       BYTEA NOT NULL,
    key_version             INTEGER NOT NULL DEFAULT 1,
    sync_seq                BIGINT NOT NULL DEFAULT nextval('global_sync_seq'),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (vault_id, account_id)
);
CREATE INDEX idx_vault_members_account_sync ON vault_members(account_id, sync_seq);

CREATE TABLE items (
    id                      UUID PRIMARY KEY,
    vault_id                UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    key_version             INTEGER NOT NULL DEFAULT 1,
    wrapped_item_key        BYTEA NOT NULL,
    ciphertext              BYTEA NOT NULL,
    revision                BIGINT NOT NULL DEFAULT 1,
    sync_seq                BIGINT NOT NULL DEFAULT nextval('global_sync_seq'),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at              TIMESTAMPTZ
);
CREATE INDEX idx_items_vault_sync ON items(vault_id, sync_seq);

CREATE TABLE item_revisions (
    id                      UUID PRIMARY KEY,
    item_id                 UUID NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    vault_id                UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    revision                BIGINT NOT NULL,
    key_version             INTEGER NOT NULL,
    wrapped_item_key        BYTEA NOT NULL,
    ciphertext              BYTEA NOT NULL,
    archived_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (item_id, revision)
);
CREATE INDEX idx_item_revisions_item ON item_revisions(item_id, revision DESC);
