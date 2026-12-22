-- Passwowld v2: password-only KDF (no Secret Key on daily login) + optional PW1 Recovery Key.
-- Existing v1 accounts retain kdf_version = 1 for full backward compatibility.

ALTER TABLE accounts
    ADD COLUMN kdf_version SMALLINT NOT NULL DEFAULT 1 CHECK (kdf_version IN (1, 2)),
    ADD COLUMN wrapped_account_key_recovery BYTEA,
    ADD COLUMN recovery_key_verifier BYTEA CHECK (
        recovery_key_verifier IS NULL OR octet_length(recovery_key_verifier) = 32
    ),
    ADD COLUMN recovery_key_updated_at TIMESTAMPTZ;
