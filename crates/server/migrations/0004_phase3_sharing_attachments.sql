-- Phase 3: X25519 Vault Sharing metadata and encrypted file attachments.
-- Zero-Knowledge: server stores only public keys, wrapped keys, opaque
-- ciphertexts, and ciphertext SHA-256 digests.

ALTER TABLE vault_members
    ADD COLUMN granted_by_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
    ADD COLUMN wrap_kind TEXT NOT NULL DEFAULT 'account_key'
        CHECK (wrap_kind IN ('account_key', 'x25519_share'));

CREATE TABLE attachments (
    id                      UUID PRIMARY KEY,
    item_id                 UUID NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    vault_id                UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    key_version             INTEGER NOT NULL DEFAULT 1,
    ciphertext              BYTEA NOT NULL,
    size_bytes              BIGINT NOT NULL CHECK (size_bytes >= 0),
    sha256                  BYTEA NOT NULL CHECK (octet_length(sha256) = 32),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_attachments_item_id ON attachments(item_id);
