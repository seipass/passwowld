//! Passwowld custom sync protocol DTOs and client/server shared contract.
//!
//! Strictly implements `SPEC/SYNC_PROTOCOL.md` (v1).

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

pub const PROTOCOL_VERSION_V1: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorResponse {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerStatusResponse {
    pub service: String,
    pub version: String,
    pub protocol_version: u32,
    pub database_backend: String,
    pub registration_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedVaultEnvelope {
    pub id: Uuid,
    pub key_version: u32,
    pub wrapped_vault_key_b64: String,
    pub ciphertext_b64: String,
    pub revision: u64,
    pub sync_seq: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub deleted_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedItemEnvelope {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub key_version: u32,
    pub wrapped_item_key_b64: String,
    pub ciphertext_b64: String,
    pub revision: u64,
    pub sync_seq: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub deleted_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPullResponse {
    pub server_sync_seq: i64,
    pub has_more: bool,
    pub vaults: Vec<EncryptedVaultEnvelope>,
    pub items: Vec<EncryptedItemEnvelope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemUpsertRequest {
    pub key_version: u32,
    pub wrapped_item_key_b64: String,
    pub ciphertext_b64: String,
    /// Must match current server revision on update; set 0 on create.
    pub expected_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictResponse {
    pub code: String,
    pub message: String,
    pub current_item: EncryptedItemEnvelope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseSyncAvailableEvent {
    pub sync_seq: i64,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn sse_event_roundtrip() {
        let ev = SseSyncAvailableEvent { sync_seq: 42 };
        let s = serde_json::to_string(&ev).unwrap();
        assert_eq!(s, r#"{"sync_seq":42}"#);
    }
}
