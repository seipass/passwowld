//! Vault/item CRUD with optimistic locking, delta sync, and SSE events.
//!
//! AAD revision rule (client encrypts, server only stores): create is
//! revision 1; an update with `expected_revision = r` stores revision
//! `r + 1`; delete does not bump the revision (ciphertext is unchanged),
//! it only sets `deleted_at` and a fresh `sync_seq` (tombstone).
//!
//! Authorization via `vault_members`: non-members get `404` (existence is
//! not leaked); viewers are read-only; editors and owners may create and
//! update vaults/items and delete items; only the owner may delete a vault.

use std::sync::Arc;
use std::time::Duration as StdDuration;

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderName, HeaderValue, StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
};
use passwowld_core_sync::{
    ConflictResponse, EncryptedItemEnvelope, EncryptedVaultEnvelope, ItemRevisionEnvelope,
    ItemRevisionsResponse, ItemUpsertRequest, SseSyncAvailableEvent, SyncPullResponse,
    TrashListResponse, VaultConflictResponse, VaultCreateRequest, VaultUpdateRequest, error_codes,
};
use serde::Deserialize;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::broadcast::error::RecvError;
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::{
    ApiError, ApiJson, ApiQuery, MAX_CIPHERTEXT_LEN, MAX_WRAPPED_KEY_LEN, decode_b64, encode_b64,
    is_unique_violation, revision_to_i64, validate_key_version,
};
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Row types and envelope conversion
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
pub(crate) struct VaultRow {
    pub(crate) id: Uuid,
    pub(crate) key_version: i32,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) revision: i64,
    pub(crate) sync_seq: i64,
    pub(crate) updated_at: OffsetDateTime,
    pub(crate) deleted_at: Option<OffsetDateTime>,
}

#[derive(sqlx::FromRow)]
pub(crate) struct MemberRow {
    pub(crate) role: String,
    pub(crate) wrapped_vault_key: Vec<u8>,
    pub(crate) wrap_kind: String,
    pub(crate) granted_by_ed25519_pub: Option<Vec<u8>>,
    pub(crate) sync_seq: i64,
    pub(crate) updated_at: OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct ItemRow {
    id: Uuid,
    vault_id: Uuid,
    key_version: i32,
    wrapped_item_key: Vec<u8>,
    ciphertext: Vec<u8>,
    revision: i64,
    sync_seq: i64,
    updated_at: OffsetDateTime,
    deleted_at: Option<OffsetDateTime>,
}

pub(crate) fn key_version_to_u32(value: i32) -> u32 {
    u32::try_from(value).unwrap_or_default()
}

pub(crate) fn revision_to_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or_default()
}

pub(crate) fn vault_envelope(vault: &VaultRow, member: &MemberRow) -> EncryptedVaultEnvelope {
    EncryptedVaultEnvelope {
        id: vault.id,
        key_version: key_version_to_u32(vault.key_version),
        wrapped_vault_key_b64: encode_b64(&member.wrapped_vault_key),
        ciphertext_b64: encode_b64(&vault.ciphertext),
        revision: revision_to_u64(vault.revision),
        // A membership change (e.g. re-wrapped vault key) must surface in
        // sync even when the vault row itself did not change.
        sync_seq: vault.sync_seq.max(member.sync_seq),
        updated_at: vault.updated_at.max(member.updated_at),
        deleted_at: vault.deleted_at,
        wrap_kind: member.wrap_kind.clone(),
        granted_by_ed25519_pub_b64: member.granted_by_ed25519_pub.as_deref().map(encode_b64),
    }
}

fn item_envelope(item: &ItemRow) -> EncryptedItemEnvelope {
    EncryptedItemEnvelope {
        id: item.id,
        vault_id: item.vault_id,
        key_version: key_version_to_u32(item.key_version),
        wrapped_item_key_b64: encode_b64(&item.wrapped_item_key),
        ciphertext_b64: encode_b64(&item.ciphertext),
        revision: revision_to_u64(item.revision),
        sync_seq: item.sync_seq,
        updated_at: item.updated_at,
        deleted_at: item.deleted_at,
    }
}

pub(crate) const VAULT_COLUMNS: &str =
    "id, key_version, ciphertext, revision, sync_seq, updated_at, deleted_at";
const ITEM_COLUMNS: &str = "id, vault_id, key_version, wrapped_item_key, ciphertext, \
                            revision, sync_seq, updated_at, deleted_at";

pub(crate) async fn fetch_member<'e, E>(
    executor: E,
    vault_id: Uuid,
    account_id: Uuid,
) -> Result<Option<MemberRow>, ApiError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let member: Option<MemberRow> = sqlx::query_as(
        "SELECT m.role, m.wrapped_vault_key, m.wrap_kind,
                g.identity_ed25519_pub AS granted_by_ed25519_pub,
                m.sync_seq, m.updated_at
         FROM vault_members m
         LEFT JOIN accounts g ON g.id = m.granted_by_account_id
         WHERE m.vault_id = $1 AND m.account_id = $2",
    )
    .bind(vault_id)
    .bind(account_id)
    .fetch_optional(executor)
    .await?;
    Ok(member)
}

pub(crate) async fn fetch_vault<'e, E>(
    executor: E,
    vault_id: Uuid,
) -> Result<Option<VaultRow>, ApiError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let vault: Option<VaultRow> =
        sqlx::query_as(&format!("SELECT {VAULT_COLUMNS} FROM vaults WHERE id = $1"))
            .bind(vault_id)
            .fetch_optional(executor)
            .await?;
    Ok(vault)
}

/// Broadcasts `sync_seq` to every member of `vault_id` (and nobody else).
/// The mutation is already committed when this runs, so a member lookup
/// failure only degrades to notifying the actor — it must not fail the
/// request that already succeeded.
pub(crate) async fn notify_vault_members(
    state: &AppState,
    pool: &PgPool,
    vault_id: Uuid,
    actor: Uuid,
    sync_seq: i64,
) {
    let account_ids: Vec<Uuid> =
        match sqlx::query_scalar("SELECT account_id FROM vault_members WHERE vault_id = $1")
            .bind(vault_id)
            .fetch_all(pool)
            .await
        {
            Ok(ids) => ids,
            Err(err) => {
                tracing::error!(error = %err, "SSE member lookup failed; notifying actor only");
                vec![actor]
            }
        };
    state.notify_sync(sync_seq, account_ids);
}

pub(crate) fn parse_path_uuid(raw: &str, field: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw)
        .map_err(|_| ApiError::invalid_request(format!("{field} is not a valid UUID")))
}

/// Membership gate: non-members see 404; `write` additionally requires the
/// editor or owner role (viewers get 403).
pub(crate) fn require_member(
    member: Option<MemberRow>,
    write: bool,
) -> Result<MemberRow, ApiError> {
    let member = member.ok_or_else(ApiError::not_found)?;
    if write && member.role != "editor" && member.role != "owner" {
        return Err(ApiError::forbidden());
    }
    Ok(member)
}

// ---------------------------------------------------------------------------
// Vaults
// ---------------------------------------------------------------------------

pub(crate) async fn create_vault(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    ApiJson(req): ApiJson<VaultCreateRequest>,
) -> Result<(StatusCode, Json<EncryptedVaultEnvelope>), ApiError> {
    if req.expected_revision != 0 {
        return Err(ApiError::invalid_request(
            "expected_revision must be 0 when creating a vault",
        ));
    }
    let key_version = validate_key_version(req.key_version)?;
    let wrapped_vault_key = decode_b64(
        "wrapped_vault_key_b64",
        &req.wrapped_vault_key_b64,
        MAX_WRAPPED_KEY_LEN,
    )?;
    let ciphertext = decode_b64("ciphertext_b64", &req.ciphertext_b64, MAX_CIPHERTEXT_LEN)?;
    let pool = state.require_db()?;

    let mut tx = pool.begin().await?;
    let vault: Result<VaultRow, sqlx::Error> = sqlx::query_as(&format!(
        "INSERT INTO vaults (id, owner_account_id, key_version, ciphertext, revision)
         VALUES ($1, $2, $3, $4, 1) RETURNING {VAULT_COLUMNS}"
    ))
    .bind(req.id)
    .bind(user.account_id)
    .bind(key_version)
    .bind(&ciphertext)
    .fetch_one(&mut *tx)
    .await;
    let vault = match vault {
        Ok(vault) => vault,
        Err(err) if is_unique_violation(&err) => {
            return Err(ApiError::already_exists("vault id already exists"));
        }
        Err(err) => return Err(ApiError::from(err)),
    };
    let member: MemberRow = sqlx::query_as(
        "INSERT INTO vault_members (vault_id, account_id, role, wrapped_vault_key, key_version)
         VALUES ($1, $2, 'owner', $3, $4)
         RETURNING role, wrapped_vault_key, wrap_kind,
                   NULL::bytea AS granted_by_ed25519_pub, sync_seq, updated_at",
    )
    .bind(req.id)
    .bind(user.account_id)
    .bind(&wrapped_vault_key)
    .bind(key_version)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    let envelope = vault_envelope(&vault, &member);
    state.notify_sync(envelope.sync_seq, vec![user.account_id]);
    Ok((StatusCode::CREATED, Json(envelope)))
}

pub(crate) async fn update_vault(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(vault_id_raw): Path<String>,
    ApiJson(req): ApiJson<VaultUpdateRequest>,
) -> Result<Response, ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    if req.expected_revision == 0 {
        return Err(ApiError::invalid_request(
            "expected_revision must be at least 1 when updating a vault",
        ));
    }
    let expected_revision = revision_to_i64(req.expected_revision)?;
    let key_version = validate_key_version(req.key_version)?;
    let wrapped_vault_key = decode_b64(
        "wrapped_vault_key_b64",
        &req.wrapped_vault_key_b64,
        MAX_WRAPPED_KEY_LEN,
    )?;
    let ciphertext = decode_b64("ciphertext_b64", &req.ciphertext_b64, MAX_CIPHERTEXT_LEN)?;
    let pool = state.require_db()?;

    let mut tx = pool.begin().await?;
    let member = require_member(
        fetch_member(&mut *tx, vault_id, user.account_id).await?,
        true,
    )?;
    let vault: Option<VaultRow> = sqlx::query_as(&format!(
        "SELECT {VAULT_COLUMNS} FROM vaults WHERE id = $1 FOR UPDATE"
    ))
    .bind(vault_id)
    .fetch_optional(&mut *tx)
    .await?;
    let vault = vault
        .filter(|v| v.deleted_at.is_none())
        .ok_or_else(ApiError::not_found)?;
    if vault.revision != expected_revision {
        return Ok((
            StatusCode::CONFLICT,
            Json(VaultConflictResponse {
                code: error_codes::REVISION_CONFLICT.to_owned(),
                message: "vault was modified since the expected revision".to_owned(),
                current_vault: vault_envelope(&vault, &member),
            }),
        )
            .into_response());
    }

    let updated_vault: VaultRow = sqlx::query_as(&format!(
        "UPDATE vaults
         SET key_version = $2, ciphertext = $3, revision = $4,
             sync_seq = nextval('global_sync_seq'), updated_at = NOW()
         WHERE id = $1 RETURNING {VAULT_COLUMNS}"
    ))
    .bind(vault_id)
    .bind(key_version)
    .bind(&ciphertext)
    .bind(expected_revision + 1)
    .fetch_one(&mut *tx)
    .await?;
    // The acting member's wrapped vault key travels with the update.
    sqlx::query(
        "UPDATE vault_members
         SET wrapped_vault_key = $3, key_version = $4,
             sync_seq = nextval('global_sync_seq'), updated_at = NOW()
         WHERE vault_id = $1 AND account_id = $2",
    )
    .bind(vault_id)
    .bind(user.account_id)
    .bind(&wrapped_vault_key)
    .bind(key_version)
    .execute(&mut *tx)
    .await?;
    let updated_member = fetch_member(&mut *tx, vault_id, user.account_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    tx.commit().await?;

    let envelope = vault_envelope(&updated_vault, &updated_member);
    notify_vault_members(&state, pool, vault_id, user.account_id, envelope.sync_seq).await;
    Ok((StatusCode::OK, Json(envelope)).into_response())
}

pub(crate) async fn delete_vault(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(vault_id_raw): Path<String>,
) -> Result<Json<EncryptedVaultEnvelope>, ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    let pool = state.require_db()?;

    let mut tx = pool.begin().await?;
    let member = require_member(
        fetch_member(&mut *tx, vault_id, user.account_id).await?,
        false,
    )?;
    if member.role != "owner" {
        return Err(ApiError::forbidden());
    }
    let vault: Option<VaultRow> = sqlx::query_as(&format!(
        "SELECT {VAULT_COLUMNS} FROM vaults WHERE id = $1 FOR UPDATE"
    ))
    .bind(vault_id)
    .fetch_optional(&mut *tx)
    .await?;
    let vault = vault.ok_or_else(ApiError::not_found)?;
    if vault.deleted_at.is_some() {
        // Idempotent: deleting a tombstone returns the tombstone.
        return Ok(Json(vault_envelope(&vault, &member)));
    }

    // Tombstone the vault (revision unchanged) and its live items, each
    // with its own fresh sync_seq, so delta sync propagates the deletion.
    let items_max_seq: Option<i64> = sqlx::query_scalar(
        "WITH updated AS (
            UPDATE items
            SET deleted_at = NOW(), sync_seq = nextval('global_sync_seq'), updated_at = NOW()
            WHERE vault_id = $1 AND deleted_at IS NULL
            RETURNING sync_seq
        ) SELECT MAX(sync_seq) FROM updated",
    )
    .bind(vault_id)
    .fetch_one(&mut *tx)
    .await?;
    let deleted_vault: VaultRow = sqlx::query_as(&format!(
        "UPDATE vaults
         SET deleted_at = NOW(), sync_seq = nextval('global_sync_seq'), updated_at = NOW()
         WHERE id = $1 RETURNING {VAULT_COLUMNS}"
    ))
    .bind(vault_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    let envelope = vault_envelope(&deleted_vault, &member);
    notify_vault_members(
        &state,
        pool,
        vault_id,
        user.account_id,
        envelope.sync_seq.max(items_max_seq.unwrap_or_default()),
    )
    .await;
    Ok(Json(envelope))
}

// ---------------------------------------------------------------------------
// Items
// ---------------------------------------------------------------------------

pub(crate) async fn create_item(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(vault_id_raw): Path<String>,
    ApiJson(req): ApiJson<ItemUpsertRequest>,
) -> Result<(StatusCode, Json<EncryptedItemEnvelope>), ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    if req.expected_revision != 0 {
        return Err(ApiError::invalid_request(
            "expected_revision must be 0 when creating an item",
        ));
    }
    let key_version = validate_key_version(req.key_version)?;
    let wrapped_item_key = decode_b64(
        "wrapped_item_key_b64",
        &req.wrapped_item_key_b64,
        MAX_WRAPPED_KEY_LEN,
    )?;
    let ciphertext = decode_b64("ciphertext_b64", &req.ciphertext_b64, MAX_CIPHERTEXT_LEN)?;
    let pool = state.require_db()?;

    let member = fetch_member(pool, vault_id, user.account_id).await?;
    require_member(member, true)?;
    let _vault = fetch_vault(pool, vault_id)
        .await?
        .filter(|v| v.deleted_at.is_none())
        .ok_or_else(ApiError::not_found)?;

    let item: Result<ItemRow, sqlx::Error> = sqlx::query_as(&format!(
        "INSERT INTO items (id, vault_id, key_version, wrapped_item_key, ciphertext, revision)
         VALUES ($1, $2, $3, $4, $5, 1) RETURNING {ITEM_COLUMNS}"
    ))
    .bind(req.id)
    .bind(vault_id)
    .bind(key_version)
    .bind(&wrapped_item_key)
    .bind(&ciphertext)
    .fetch_one(pool)
    .await;
    let item = match item {
        Ok(item) => item,
        Err(err) if is_unique_violation(&err) => {
            return Err(ApiError::already_exists("item id already exists"));
        }
        Err(err) => return Err(ApiError::from(err)),
    };

    let envelope = item_envelope(&item);
    notify_vault_members(&state, pool, vault_id, user.account_id, envelope.sync_seq).await;
    Ok((StatusCode::CREATED, Json(envelope)))
}

pub(crate) async fn update_item(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((vault_id_raw, item_id_raw)): Path<(String, String)>,
    ApiJson(req): ApiJson<ItemUpsertRequest>,
) -> Result<Response, ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    let item_id = parse_path_uuid(&item_id_raw, "item_id")?;
    if req.id != item_id {
        return Err(ApiError::invalid_request(
            "item id in body must match the path",
        ));
    }
    if req.expected_revision == 0 {
        return Err(ApiError::invalid_request(
            "expected_revision must be at least 1 when updating an item",
        ));
    }
    let expected_revision = revision_to_i64(req.expected_revision)?;
    let key_version = validate_key_version(req.key_version)?;
    let wrapped_item_key = decode_b64(
        "wrapped_item_key_b64",
        &req.wrapped_item_key_b64,
        MAX_WRAPPED_KEY_LEN,
    )?;
    let ciphertext = decode_b64("ciphertext_b64", &req.ciphertext_b64, MAX_CIPHERTEXT_LEN)?;
    let pool = state.require_db()?;

    let mut tx = pool.begin().await?;
    let member = fetch_member(&mut *tx, vault_id, user.account_id).await?;
    require_member(member, true)?;
    let item: Option<ItemRow> = sqlx::query_as(&format!(
        "SELECT {ITEM_COLUMNS} FROM items WHERE id = $1 AND vault_id = $2 FOR UPDATE"
    ))
    .bind(item_id)
    .bind(vault_id)
    .fetch_optional(&mut *tx)
    .await?;
    let item = item
        .filter(|i| i.deleted_at.is_none())
        .ok_or_else(ApiError::not_found)?;
    if item.revision != expected_revision {
        return Ok((
            StatusCode::CONFLICT,
            Json(ConflictResponse {
                code: error_codes::REVISION_CONFLICT.to_owned(),
                message: "item was modified since the expected revision".to_owned(),
                current_item: item_envelope(&item),
            }),
        )
            .into_response());
    }

    // Archive the current version before overwriting it.
    sqlx::query(
        "INSERT INTO item_revisions
            (id, item_id, vault_id, revision, key_version, wrapped_item_key, ciphertext)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(Uuid::now_v7())
    .bind(item.id)
    .bind(item.vault_id)
    .bind(item.revision)
    .bind(item.key_version)
    .bind(&item.wrapped_item_key)
    .bind(&item.ciphertext)
    .execute(&mut *tx)
    .await?;

    let updated: ItemRow = sqlx::query_as(&format!(
        "UPDATE items
         SET key_version = $2, wrapped_item_key = $3, ciphertext = $4, revision = $5,
             sync_seq = nextval('global_sync_seq'), updated_at = NOW()
         WHERE id = $1 RETURNING {ITEM_COLUMNS}"
    ))
    .bind(item_id)
    .bind(key_version)
    .bind(&wrapped_item_key)
    .bind(&ciphertext)
    .bind(expected_revision + 1)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    let envelope = item_envelope(&updated);
    notify_vault_members(&state, pool, vault_id, user.account_id, envelope.sync_seq).await;
    Ok((StatusCode::OK, Json(envelope)).into_response())
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct DeleteItemQuery {
    #[serde(default)]
    pub permanent: bool,
}

pub(crate) async fn delete_item(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((vault_id_raw, item_id_raw)): Path<(String, String)>,
    ApiQuery(query): ApiQuery<DeleteItemQuery>,
) -> Result<Response, ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    let item_id = parse_path_uuid(&item_id_raw, "item_id")?;
    let pool = state.require_db()?;

    let member = fetch_member(pool, vault_id, user.account_id).await?;
    require_member(member, true)?;

    if query.permanent {
        let _vault = fetch_vault(pool, vault_id)
            .await?
            .filter(|v| v.deleted_at.is_none())
            .ok_or_else(ApiError::not_found)?;
        let deleted = sqlx::query("DELETE FROM items WHERE id = $1 AND vault_id = $2")
            .bind(item_id)
            .bind(vault_id)
            .execute(pool)
            .await?;
        if deleted.rows_affected() == 0 {
            return Err(ApiError::not_found());
        }
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    let item: Option<ItemRow> = sqlx::query_as(&format!(
        "SELECT {ITEM_COLUMNS} FROM items WHERE id = $1 AND vault_id = $2"
    ))
    .bind(item_id)
    .bind(vault_id)
    .fetch_optional(pool)
    .await?;
    let item = item.ok_or_else(ApiError::not_found)?;
    if item.deleted_at.is_some() {
        // Idempotent: deleting a tombstone returns the tombstone.
        return Ok((StatusCode::OK, Json(item_envelope(&item))).into_response());
    }

    let deleted: ItemRow = sqlx::query_as(&format!(
        "UPDATE items
         SET deleted_at = NOW(), sync_seq = nextval('global_sync_seq'), updated_at = NOW()
         WHERE id = $1 AND vault_id = $2 RETURNING {ITEM_COLUMNS}"
    ))
    .bind(item_id)
    .bind(vault_id)
    .fetch_one(pool)
    .await?;

    let envelope = item_envelope(&deleted);
    notify_vault_members(&state, pool, vault_id, user.account_id, envelope.sync_seq).await;
    Ok((StatusCode::OK, Json(envelope)).into_response())
}

// ---------------------------------------------------------------------------
// Trash, restore & revision history
// ---------------------------------------------------------------------------

pub(crate) async fn list_trash(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<TrashListResponse>, ApiError> {
    let pool = state.require_db()?;
    let rows: Vec<ItemRow> = sqlx::query_as(
        "SELECT i.id, i.vault_id, i.key_version, i.wrapped_item_key, i.ciphertext,
                i.revision, i.sync_seq, i.updated_at, i.deleted_at
         FROM items i
         JOIN vaults v ON v.id = i.vault_id
         JOIN vault_members m ON m.vault_id = v.id AND m.account_id = $1
         WHERE i.deleted_at IS NOT NULL AND v.deleted_at IS NULL
         ORDER BY i.deleted_at DESC",
    )
    .bind(user.account_id)
    .fetch_all(pool)
    .await?;

    Ok(Json(TrashListResponse {
        items: rows.iter().map(item_envelope).collect(),
    }))
}

pub(crate) async fn restore_item(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((vault_id_raw, item_id_raw)): Path<(String, String)>,
) -> Result<Json<EncryptedItemEnvelope>, ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    let item_id = parse_path_uuid(&item_id_raw, "item_id")?;
    let pool = state.require_db()?;

    let mut tx = pool.begin().await?;
    let member = fetch_member(&mut *tx, vault_id, user.account_id).await?;
    require_member(member, true)?;
    let _vault = fetch_vault(&mut *tx, vault_id)
        .await?
        .filter(|v| v.deleted_at.is_none())
        .ok_or_else(ApiError::not_found)?;

    let item: Option<ItemRow> = sqlx::query_as(&format!(
        "SELECT {ITEM_COLUMNS} FROM items WHERE id = $1 AND vault_id = $2 FOR UPDATE"
    ))
    .bind(item_id)
    .bind(vault_id)
    .fetch_optional(&mut *tx)
    .await?;
    let item = item.ok_or_else(ApiError::not_found)?;
    if item.deleted_at.is_none() {
        return Err(ApiError::invalid_request("item is not deleted"));
    }

    // Keep `revision` unchanged so the encrypted payload's AAD remains valid.
    let restored: ItemRow = sqlx::query_as(&format!(
        "UPDATE items
         SET deleted_at = NULL, sync_seq = nextval('global_sync_seq'), updated_at = NOW()
         WHERE id = $1 AND vault_id = $2 RETURNING {ITEM_COLUMNS}"
    ))
    .bind(item_id)
    .bind(vault_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    let envelope = item_envelope(&restored);
    notify_vault_members(&state, pool, vault_id, user.account_id, envelope.sync_seq).await;
    Ok(Json(envelope))
}

#[derive(sqlx::FromRow)]
struct ItemRevisionRow {
    id: Uuid,
    item_id: Uuid,
    vault_id: Uuid,
    revision: i64,
    key_version: i32,
    wrapped_item_key: Vec<u8>,
    ciphertext: Vec<u8>,
    archived_at: OffsetDateTime,
}

pub(crate) async fn list_item_revisions(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((vault_id_raw, item_id_raw)): Path<(String, String)>,
) -> Result<Json<ItemRevisionsResponse>, ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    let item_id = parse_path_uuid(&item_id_raw, "item_id")?;
    let pool = state.require_db()?;

    let member = fetch_member(pool, vault_id, user.account_id).await?;
    require_member(member, false)?;

    let exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM items WHERE id = $1 AND vault_id = $2")
            .bind(item_id)
            .bind(vault_id)
            .fetch_optional(pool)
            .await?;
    if exists.is_none() {
        return Err(ApiError::not_found());
    }

    let rows: Vec<ItemRevisionRow> = sqlx::query_as(
        "SELECT id, item_id, vault_id, revision, key_version,
                wrapped_item_key, ciphertext, archived_at
         FROM item_revisions
         WHERE item_id = $1 AND vault_id = $2
         ORDER BY revision DESC",
    )
    .bind(item_id)
    .bind(vault_id)
    .fetch_all(pool)
    .await?;

    let revisions = rows
        .into_iter()
        .map(|row| ItemRevisionEnvelope {
            id: row.id,
            item_id: row.item_id,
            vault_id: row.vault_id,
            revision: revision_to_u64(row.revision),
            key_version: key_version_to_u32(row.key_version),
            wrapped_item_key_b64: encode_b64(&row.wrapped_item_key),
            ciphertext_b64: encode_b64(&row.ciphertext),
            archived_at: row.archived_at,
        })
        .collect();
    Ok(Json(ItemRevisionsResponse { revisions }))
}

// ---------------------------------------------------------------------------
// Sync
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub(crate) struct SyncQuery {
    pub since: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct SyncVaultRow {
    id: Uuid,
    key_version: i32,
    wrapped_vault_key: Vec<u8>,
    wrap_kind: String,
    granted_by_ed25519_pub: Option<Vec<u8>>,
    ciphertext: Vec<u8>,
    revision: i64,
    sync_seq: i64,
    updated_at: OffsetDateTime,
    member_updated_at: OffsetDateTime,
    deleted_at: Option<OffsetDateTime>,
}

pub(crate) async fn sync(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    ApiQuery(query): ApiQuery<SyncQuery>,
) -> Result<Json<SyncPullResponse>, ApiError> {
    let since = query.since.unwrap_or(0).max(0);
    let limit = query.limit.unwrap_or(500).clamp(1, 1000);
    // Fetch one extra row per kind so has_more is exact after merging.
    let fetch_limit = limit + 1;
    let pool = state.require_db()?;

    let vault_rows: Vec<SyncVaultRow> = sqlx::query_as(
        "SELECT v.id, v.key_version, m.wrapped_vault_key, m.wrap_kind,
                g.identity_ed25519_pub AS granted_by_ed25519_pub,
                v.ciphertext, v.revision,
                GREATEST(v.sync_seq, m.sync_seq) AS sync_seq,
                v.updated_at, m.updated_at AS member_updated_at, v.deleted_at
         FROM vaults v
         JOIN vault_members m ON m.vault_id = v.id AND m.account_id = $1
         LEFT JOIN accounts g ON g.id = m.granted_by_account_id
         WHERE GREATEST(v.sync_seq, m.sync_seq) > $2
         ORDER BY sync_seq ASC
         LIMIT $3",
    )
    .bind(user.account_id)
    .bind(since)
    .bind(fetch_limit)
    .fetch_all(pool)
    .await?;

    let item_rows: Vec<ItemRow> = sqlx::query_as(
        "SELECT i.id, i.vault_id, i.key_version, i.wrapped_item_key, i.ciphertext,
                i.revision, i.sync_seq, i.updated_at, i.deleted_at
         FROM items i
         JOIN vault_members m ON m.vault_id = i.vault_id AND m.account_id = $1
         WHERE i.sync_seq > $2
         ORDER BY i.sync_seq ASC
         LIMIT $3",
    )
    .bind(user.account_id)
    .bind(since)
    .bind(fetch_limit)
    .fetch_all(pool)
    .await?;

    // Merge the two sync_seq-ordered streams and take the first `limit`.
    // sync_seq values come from one global sequence, so the merged order
    // is strictly increasing and `server_sync_seq` is a safe cursor.
    let mut vaults: Vec<EncryptedVaultEnvelope> = Vec::new();
    let mut items: Vec<EncryptedItemEnvelope> = Vec::new();
    let mut vault_iter = vault_rows.into_iter().peekable();
    let mut item_iter = item_rows.into_iter().peekable();
    let mut taken: i64 = 0;
    let mut server_sync_seq = since;
    while taken < limit {
        let take_vault = match (vault_iter.peek(), item_iter.peek()) {
            (Some(v), Some(i)) => v.sync_seq < i.sync_seq,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        if take_vault {
            if let Some(row) = vault_iter.next() {
                server_sync_seq = row.sync_seq;
                vaults.push(EncryptedVaultEnvelope {
                    id: row.id,
                    key_version: key_version_to_u32(row.key_version),
                    wrapped_vault_key_b64: encode_b64(&row.wrapped_vault_key),
                    ciphertext_b64: encode_b64(&row.ciphertext),
                    revision: revision_to_u64(row.revision),
                    sync_seq: row.sync_seq,
                    updated_at: row.updated_at.max(row.member_updated_at),
                    deleted_at: row.deleted_at,
                    wrap_kind: row.wrap_kind,
                    granted_by_ed25519_pub_b64: row
                        .granted_by_ed25519_pub
                        .as_deref()
                        .map(encode_b64),
                });
            }
        } else if let Some(row) = item_iter.next() {
            server_sync_seq = row.sync_seq;
            items.push(item_envelope(&row));
        }
        taken += 1;
    }
    let has_more = vault_iter.peek().is_some() || item_iter.peek().is_some();

    Ok(Json(SyncPullResponse {
        server_sync_seq,
        has_more,
        vaults,
        items,
    }))
}

/// Highest `sync_seq` currently visible to the account (0 when none).
async fn visible_max_sync_seq(pool: &PgPool, account_id: Uuid) -> Result<i64, ApiError> {
    let max_seq: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(s), 0) FROM (
            SELECT GREATEST(v.sync_seq, m.sync_seq) AS s
            FROM vaults v
            JOIN vault_members m ON m.vault_id = v.id AND m.account_id = $1
            UNION ALL
            SELECT i.sync_seq AS s
            FROM items i
            JOIN vault_members m ON m.vault_id = i.vault_id AND m.account_id = $1
        ) visible",
    )
    .bind(account_id)
    .fetch_one(pool)
    .await?;
    Ok(max_seq)
}

// ---------------------------------------------------------------------------
// SSE events
// ---------------------------------------------------------------------------

fn sync_available_event(sync_seq: i64) -> Event {
    let data = serde_json::to_string(&SseSyncAvailableEvent { sync_seq })
        .unwrap_or_else(|_| format!("{{\"sync_seq\":{sync_seq}}}"));
    Event::default().event("sync_available").data(data)
}

pub(crate) async fn events(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Response, ApiError> {
    let pool = state.require_db()?.clone();
    // Subscribe before reading the initial cursor so no commit is missed
    // between the initial event and the live stream.
    let mut broadcast_rx = state.sync_events.subscribe();
    let initial_seq = visible_max_sync_seq(&pool, user.account_id).await?;

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, std::convert::Infallible>>(16);
    tokio::spawn(async move {
        if tx
            .send(Ok(sync_available_event(initial_seq)))
            .await
            .is_err()
        {
            return;
        }
        loop {
            match broadcast_rx.recv().await {
                Ok(event) => {
                    // Metadata isolation: only the changed vault's members
                    // learn that a change happened.
                    if !event.account_ids.contains(&user.account_id) {
                        continue;
                    }
                    if tx
                        .send(Ok(sync_available_event(event.sync_seq)))
                        .await
                        .is_err()
                    {
                        return; // client disconnected
                    }
                }
                Err(RecvError::Lagged(_)) => {
                    // Missed notifications: re-report the visible cursor so
                    // the client pulls everything it may have missed.
                    match visible_max_sync_seq(&pool, user.account_id).await {
                        Ok(sync_seq) => {
                            if tx.send(Ok(sync_available_event(sync_seq))).await.is_err() {
                                return;
                            }
                        }
                        Err(err) => {
                            tracing::error!(code = err.code(), "SSE cursor refresh failed");
                            return;
                        }
                    }
                }
                Err(RecvError::Closed) => return,
            }
        }
    });

    let sse = Sse::new(ReceiverStream::new(rx))
        .keep_alive(KeepAlive::new().interval(StdDuration::from_secs(15)));
    Ok((
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
            (
                HeaderName::from_static("x-accel-buffering"),
                HeaderValue::from_static("no"),
            ),
        ],
        sse,
    )
        .into_response())
}
