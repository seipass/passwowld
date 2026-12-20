-- Passwowld Phase 1B: account 2FA TOTP replay protection and recovery codes.
-- PostgreSQL-only by design. Does not modify 0001_initial_schema.sql or 0002_refresh_rotation.sql.

-- Records the latest 30-second TOTP time step accepted for this account so
-- codes from the same or earlier steps cannot be replayed.
ALTER TABLE accounts ADD COLUMN totp_2fa_last_step BIGINT;

-- Single-use recovery codes (only SHA-256 hashes bound to account_id are stored).
CREATE TABLE account_recovery_codes (
    id                      UUID PRIMARY KEY,
    account_id              UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    code_hash               BYTEA NOT NULL CHECK (octet_length(code_hash) = 32),
    used_at                 TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_account_recovery_codes_account_id ON account_recovery_codes(account_id);
