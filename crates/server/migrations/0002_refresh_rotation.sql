-- Passwowld Phase 1A: refresh-token rotation bookkeeping + sync indexes.
-- PostgreSQL-only by design. Does not modify 0001_initial_schema.sql.

-- Set when a refresh token is rotated (exchanged for a successor in the same
-- token family). Presenting a token whose rotated_at is already set is reuse
-- and revokes the whole family. rotated_at is distinct from revoked_at so
-- reuse can be told apart from an ordinary logout/family revocation.
ALTER TABLE sessions ADD COLUMN rotated_at TIMESTAMPTZ;

-- Family revocation / active-session lookups.
CREATE INDEX idx_sessions_family_active
    ON sessions (token_family_id)
    WHERE revoked_at IS NULL;

-- Expiry sweeps over still-active sessions.
CREATE INDEX idx_sessions_active_expires
    ON sessions (expires_at)
    WHERE revoked_at IS NULL;

-- Global sync scans: GET /v1/sync filters/orders by sync_seq across the
-- caller's vaults (vault + member rows) and items.
CREATE INDEX idx_vaults_sync_seq ON vaults (sync_seq);
CREATE INDEX idx_vault_members_sync_seq ON vault_members (sync_seq);
CREATE INDEX idx_items_sync_seq ON items (sync_seq);

-- Live-items-per-vault lookups (vault tombstoning cascades to its items).
CREATE INDEX idx_items_vault_live
    ON items (vault_id)
    WHERE deleted_at IS NULL;
