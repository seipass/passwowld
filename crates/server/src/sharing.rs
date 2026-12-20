//! Phase 3 endpoints: X25519 vault sharing (with role isolation & atomic key
//! rotation) and encrypted file attachments.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use passwowld_core_crypto::normalize_email;
use passwowld_core_sync::{
    AccountPublicKeyResponse, AddVaultMemberRequest, AttachmentDownloadResponse,
    AttachmentListResponse, AttachmentMetadataResponse, AttachmentUploadRequest,
    RotateVaultKeyRequest, UpdateVaultMemberRoleRequest, VaultConflictResponse, VaultMemberInfo,
    VaultMembersResponse, error_codes,
};
use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::{
    ApiError, ApiJson, ApiQuery, MAX_CIPHERTEXT_LEN, MAX_WRAPPED_KEY_LEN, decode_b64,
    decode_b64_exact, encode_b64, is_unique_violation, revision_to_i64, validate_email,
    validate_key_version,
};
use crate::resources::{
    VAULT_COLUMNS, VaultRow, fetch_member, fetch_vault, key_version_to_u32, notify_vault_members,
    parse_path_uuid, require_member, vault_envelope,
};
use crate::state::AppState;

const SHA256_LEN: usize = 32;
const ATTACHMENT_CIPHERTEXT_OVERHEAD_BYTES: usize = 1024;

fn validate_role(role: &str) -> Result<&str, ApiError> {
    match role {
        "owner" | "editor" | "viewer" => Ok(role),
        _ => Err(ApiError::invalid_request(
            "role must be one of: owner, editor, viewer",
        )),
    }
}

fn validate_wrap_kind(wrap_kind: &str) -> Result<&str, ApiError> {
    match wrap_kind {
        "account_key" | "x25519_share" => Ok(wrap_kind),
        _ => Err(ApiError::invalid_request(
            "wrap_kind must be one of: account_key, x25519_share",
        )),
    }
}

fn size_bytes_to_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Account public key lookup
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub(crate) struct PublicKeyQuery {
    pub email: String,
}

#[derive(sqlx::FromRow)]
struct AccountPublicKeyRow {
    id: Uuid,
    email_normalized: String,
    identity_x25519_pub: Vec<u8>,
    identity_ed25519_pub: Vec<u8>,
}

pub(crate) async fn get_account_public_key(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    ApiQuery(query): ApiQuery<PublicKeyQuery>,
) -> Result<Json<AccountPublicKeyResponse>, ApiError> {
    let email_norm = normalize_email(&query.email);
    validate_email(&email_norm)?;
    let pool = state.require_db()?;

    let row: Option<AccountPublicKeyRow> = sqlx::query_as(
        "SELECT id, email_normalized, identity_x25519_pub, identity_ed25519_pub
         FROM accounts WHERE email_normalized = $1",
    )
    .bind(&email_norm)
    .fetch_optional(pool)
    .await?;
    let row = row.ok_or_else(ApiError::not_found)?;

    Ok(Json(AccountPublicKeyResponse {
        account_id: row.id,
        email_normalized: row.email_normalized,
        identity_x25519_pub_b64: encode_b64(&row.identity_x25519_pub),
        identity_ed25519_pub_b64: encode_b64(&row.identity_ed25519_pub),
    }))
}

// ---------------------------------------------------------------------------
// Vault membership & sharing
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct VaultMemberInfoRow {
    account_id: Uuid,
    email_normalized: String,
    role: String,
    key_version: i32,
    wrap_kind: String,
    created_at: OffsetDateTime,
}

impl From<VaultMemberInfoRow> for VaultMemberInfo {
    fn from(row: VaultMemberInfoRow) -> Self {
        Self {
            account_id: row.account_id,
            email_normalized: row.email_normalized,
            role: row.role,
            key_version: key_version_to_u32(row.key_version),
            wrap_kind: row.wrap_kind,
            created_at: row.created_at,
        }
    }
}

pub(crate) async fn list_vault_members(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(vault_id_raw): Path<String>,
) -> Result<Json<VaultMembersResponse>, ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    let pool = state.require_db()?;

    require_member(fetch_member(pool, vault_id, user.account_id).await?, false)?;
    let _vault = fetch_vault(pool, vault_id)
        .await?
        .filter(|v| v.deleted_at.is_none())
        .ok_or_else(ApiError::not_found)?;

    let rows: Vec<VaultMemberInfoRow> = sqlx::query_as(
        "SELECT m.account_id, a.email_normalized, m.role, m.key_version, m.wrap_kind, m.created_at
         FROM vault_members m
         JOIN accounts a ON a.id = m.account_id
         WHERE m.vault_id = $1
         ORDER BY m.created_at ASC, a.email_normalized ASC",
    )
    .bind(vault_id)
    .fetch_all(pool)
    .await?;

    Ok(Json(VaultMembersResponse {
        members: rows.into_iter().map(VaultMemberInfo::from).collect(),
    }))
}

pub(crate) async fn add_vault_member(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(vault_id_raw): Path<String>,
    ApiJson(req): ApiJson<AddVaultMemberRequest>,
) -> Result<(StatusCode, Json<VaultMemberInfo>), ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    let role = validate_role(&req.role)?;
    let wrap_kind = validate_wrap_kind(&req.wrap_kind)?;
    let key_version = validate_key_version(req.key_version)?;
    let wrapped_vault_key = decode_b64(
        "wrapped_vault_key_b64",
        &req.wrapped_vault_key_b64,
        MAX_WRAPPED_KEY_LEN,
    )?;
    let pool = state.require_db()?;

    let mut tx = pool.begin().await?;
    let caller = require_member(
        fetch_member(&mut *tx, vault_id, user.account_id).await?,
        false,
    )?;
    if caller.role != "owner" {
        return Err(ApiError::forbidden());
    }
    let _vault = fetch_vault(&mut *tx, vault_id)
        .await?
        .filter(|v| v.deleted_at.is_none())
        .ok_or_else(ApiError::not_found)?;

    let target_email: Option<String> =
        sqlx::query_scalar("SELECT email_normalized FROM accounts WHERE id = $1")
            .bind(req.account_id)
            .fetch_optional(&mut *tx)
            .await?;
    let target_email = target_email.ok_or_else(ApiError::not_found)?;

    let inserted: Result<(i64, OffsetDateTime), sqlx::Error> = sqlx::query_as(
        "INSERT INTO vault_members
            (vault_id, account_id, role, wrapped_vault_key, key_version,
             granted_by_account_id, wrap_kind, sync_seq)
         VALUES ($1, $2, $3, $4, $5, $6, $7, nextval('global_sync_seq'))
         RETURNING sync_seq, created_at",
    )
    .bind(vault_id)
    .bind(req.account_id)
    .bind(role)
    .bind(&wrapped_vault_key)
    .bind(key_version)
    .bind(user.account_id)
    .bind(wrap_kind)
    .fetch_one(&mut *tx)
    .await;
    let (sync_seq, created_at) = match inserted {
        Ok(row) => row,
        Err(err) if is_unique_violation(&err) => {
            return Err(ApiError::already_exists(
                "account is already a member of this vault",
            ));
        }
        Err(err) => return Err(ApiError::from(err)),
    };
    tx.commit().await?;

    notify_vault_members(&state, pool, vault_id, user.account_id, sync_seq).await;
    Ok((
        StatusCode::CREATED,
        Json(VaultMemberInfo {
            account_id: req.account_id,
            email_normalized: target_email,
            role: role.to_owned(),
            key_version: req.key_version,
            wrap_kind: wrap_kind.to_owned(),
            created_at,
        }),
    ))
}

pub(crate) async fn update_vault_member_role(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((vault_id_raw, account_id_raw)): Path<(String, String)>,
    ApiJson(req): ApiJson<UpdateVaultMemberRoleRequest>,
) -> Result<Json<VaultMemberInfo>, ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    let target_account_id = parse_path_uuid(&account_id_raw, "account_id")?;
    let new_role = validate_role(&req.role)?;
    let pool = state.require_db()?;

    let mut tx = pool.begin().await?;
    // Lock vault row to serialize concurrent owner role changes.
    let vault: Option<VaultRow> = sqlx::query_as(&format!(
        "SELECT {VAULT_COLUMNS} FROM vaults WHERE id = $1 FOR UPDATE"
    ))
    .bind(vault_id)
    .fetch_optional(&mut *tx)
    .await?;
    let caller = require_member(
        fetch_member(&mut *tx, vault_id, user.account_id).await?,
        false,
    )?;
    if caller.role != "owner" {
        return Err(ApiError::forbidden());
    }
    let _vault = vault
        .filter(|v| v.deleted_at.is_none())
        .ok_or_else(ApiError::not_found)?;

    let target_role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM vault_members WHERE vault_id = $1 AND account_id = $2 FOR UPDATE",
    )
    .bind(vault_id)
    .bind(target_account_id)
    .fetch_optional(&mut *tx)
    .await?;
    let target_role = target_role.ok_or_else(ApiError::not_found)?;

    if target_role == "owner" && new_role != "owner" {
        let owner_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM vault_members WHERE vault_id = $1 AND role = 'owner'",
        )
        .bind(vault_id)
        .fetch_one(&mut *tx)
        .await?;
        if owner_count <= 1 {
            return Err(ApiError::invalid_request("cannot demote the last owner"));
        }
    }

    let sync_seq: i64 = sqlx::query_scalar(
        "UPDATE vault_members
         SET role = $3, sync_seq = nextval('global_sync_seq'), updated_at = NOW()
         WHERE vault_id = $1 AND account_id = $2
         RETURNING sync_seq",
    )
    .bind(vault_id)
    .bind(target_account_id)
    .bind(new_role)
    .fetch_one(&mut *tx)
    .await?;

    let info: VaultMemberInfoRow = sqlx::query_as(
        "SELECT m.account_id, a.email_normalized, m.role, m.key_version, m.wrap_kind, m.created_at
         FROM vault_members m
         JOIN accounts a ON a.id = m.account_id
         WHERE m.vault_id = $1 AND m.account_id = $2",
    )
    .bind(vault_id)
    .bind(target_account_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    notify_vault_members(&state, pool, vault_id, user.account_id, sync_seq).await;
    Ok(Json(VaultMemberInfo::from(info)))
}

pub(crate) async fn remove_vault_member(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((vault_id_raw, account_id_raw)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    let target_account_id = parse_path_uuid(&account_id_raw, "account_id")?;
    let pool = state.require_db()?;

    let mut tx = pool.begin().await?;
    // Lock vault row to serialize concurrent removals / last-owner checks.
    let vault: Option<VaultRow> = sqlx::query_as(&format!(
        "SELECT {VAULT_COLUMNS} FROM vaults WHERE id = $1 FOR UPDATE"
    ))
    .bind(vault_id)
    .fetch_optional(&mut *tx)
    .await?;
    let caller = require_member(
        fetch_member(&mut *tx, vault_id, user.account_id).await?,
        false,
    )?;
    if caller.role != "owner" && user.account_id != target_account_id {
        return Err(ApiError::forbidden());
    }
    let _vault = vault
        .filter(|v| v.deleted_at.is_none())
        .ok_or_else(ApiError::not_found)?;

    let target_role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM vault_members WHERE vault_id = $1 AND account_id = $2 FOR UPDATE",
    )
    .bind(vault_id)
    .bind(target_account_id)
    .fetch_optional(&mut *tx)
    .await?;
    let target_role = target_role.ok_or_else(ApiError::not_found)?;

    if target_role == "owner" {
        let owner_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM vault_members WHERE vault_id = $1 AND role = 'owner'",
        )
        .bind(vault_id)
        .fetch_one(&mut *tx)
        .await?;
        if owner_count <= 1 {
            return Err(ApiError::invalid_request("cannot remove the last owner"));
        }
    }

    // Capture member IDs before delete so we can notify remaining members cleanly.
    let member_ids_before: Vec<Uuid> =
        sqlx::query_scalar("SELECT account_id FROM vault_members WHERE vault_id = $1")
            .bind(vault_id)
            .fetch_all(&mut *tx)
            .await?;

    sqlx::query("DELETE FROM vault_members WHERE vault_id = $1 AND account_id = $2")
        .bind(vault_id)
        .bind(target_account_id)
        .execute(&mut *tx)
        .await?;
    let sync_seq: i64 = sqlx::query_scalar("SELECT nextval('global_sync_seq')")
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;

    let remaining_ids: Vec<Uuid> = member_ids_before
        .into_iter()
        .filter(|id| *id != target_account_id)
        .collect();
    state.notify_sync(sync_seq, remaining_ids);
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Atomic vault key rotation
// ---------------------------------------------------------------------------

pub(crate) async fn rotate_vault_key(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(vault_id_raw): Path<String>,
    ApiJson(req): ApiJson<RotateVaultKeyRequest>,
) -> Result<Response, ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    let new_key_version = validate_key_version(req.new_key_version)?;
    if req.expected_revision == 0 {
        return Err(ApiError::invalid_request(
            "expected_revision must be at least 1 when rotating a vault key",
        ));
    }
    let expected_revision = revision_to_i64(req.expected_revision)?;
    let ciphertext = decode_b64("ciphertext_b64", &req.ciphertext_b64, MAX_CIPHERTEXT_LEN)?;

    let mut seen_accounts = BTreeSet::new();
    let mut decoded_wraps = Vec::with_capacity(req.member_wraps.len());
    for entry in &req.member_wraps {
        if !seen_accounts.insert(entry.account_id) {
            return Err(ApiError::invalid_request(
                "member_wraps contains duplicate account_id",
            ));
        }
        let wrap_kind = validate_wrap_kind(&entry.wrap_kind)?;
        let wrapped_key = decode_b64(
            "wrapped_vault_key_b64",
            &entry.wrapped_vault_key_b64,
            MAX_WRAPPED_KEY_LEN,
        )?;
        decoded_wraps.push((entry.account_id, wrapped_key, wrap_kind));
    }

    let pool = state.require_db()?;
    let mut tx = pool.begin().await?;
    let caller = require_member(
        fetch_member(&mut *tx, vault_id, user.account_id).await?,
        false,
    )?;
    if caller.role != "owner" {
        return Err(ApiError::forbidden());
    }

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
                current_vault: vault_envelope(&vault, &caller),
            }),
        )
            .into_response());
    }

    let expected_key_version = vault
        .key_version
        .checked_add(1)
        .ok_or_else(|| ApiError::invalid_request("key_version overflow"))?;
    if new_key_version != expected_key_version {
        return Err(ApiError::invalid_request(
            "new_key_version must equal current key_version + 1",
        ));
    }

    let current_member_ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT account_id FROM vault_members WHERE vault_id = $1 FOR UPDATE")
            .bind(vault_id)
            .fetch_all(&mut *tx)
            .await?;
    let current_set: BTreeSet<Uuid> = current_member_ids.iter().copied().collect();
    if current_set != seen_accounts {
        return Err(ApiError::invalid_request(
            "member_wraps must exactly match the current vault members",
        ));
    }

    let updated_vault: VaultRow = sqlx::query_as(&format!(
        "UPDATE vaults
         SET key_version = $2, ciphertext = $3, revision = $4,
             sync_seq = nextval('global_sync_seq'), updated_at = NOW()
         WHERE id = $1
         RETURNING {VAULT_COLUMNS}"
    ))
    .bind(vault_id)
    .bind(new_key_version)
    .bind(&ciphertext)
    .bind(expected_revision + 1)
    .fetch_one(&mut *tx)
    .await?;

    let mut max_sync_seq = updated_vault.sync_seq;
    for (account_id, wrapped_key, wrap_kind) in decoded_wraps {
        let member_seq: i64 = sqlx::query_scalar(
            "UPDATE vault_members
             SET wrapped_vault_key = $3, key_version = $4, wrap_kind = $5,
                 granted_by_account_id = $6, sync_seq = nextval('global_sync_seq'),
                 updated_at = NOW()
             WHERE vault_id = $1 AND account_id = $2
             RETURNING sync_seq",
        )
        .bind(vault_id)
        .bind(account_id)
        .bind(&wrapped_key)
        .bind(new_key_version)
        .bind(wrap_kind)
        .bind(user.account_id)
        .fetch_one(&mut *tx)
        .await?;
        max_sync_seq = max_sync_seq.max(member_seq);
    }

    let updated_caller = fetch_member(&mut *tx, vault_id, user.account_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    tx.commit().await?;

    let envelope = vault_envelope(&updated_vault, &updated_caller);
    notify_vault_members(&state, pool, vault_id, user.account_id, max_sync_seq).await;
    Ok((StatusCode::OK, Json(envelope)).into_response())
}

// ---------------------------------------------------------------------------
// Encrypted file attachments
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct AttachmentMetaRow {
    id: Uuid,
    item_id: Uuid,
    vault_id: Uuid,
    key_version: i32,
    size_bytes: i64,
    sha256: Vec<u8>,
    created_at: OffsetDateTime,
}

impl From<AttachmentMetaRow> for AttachmentMetadataResponse {
    fn from(row: AttachmentMetaRow) -> Self {
        Self {
            id: row.id,
            item_id: row.item_id,
            vault_id: row.vault_id,
            key_version: key_version_to_u32(row.key_version),
            size_bytes: size_bytes_to_u64(row.size_bytes),
            sha256_b64: encode_b64(&row.sha256),
            created_at: row.created_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct AttachmentFullRow {
    id: Uuid,
    item_id: Uuid,
    vault_id: Uuid,
    key_version: i32,
    size_bytes: i64,
    sha256: Vec<u8>,
    ciphertext: Vec<u8>,
    created_at: OffsetDateTime,
}

pub(crate) async fn upload_attachment(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((vault_id_raw, item_id_raw)): Path<(String, String)>,
    ApiJson(req): ApiJson<AttachmentUploadRequest>,
) -> Result<(StatusCode, Json<AttachmentMetadataResponse>), ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    let item_id = parse_path_uuid(&item_id_raw, "item_id")?;
    let key_version = validate_key_version(req.key_version)?;

    let max_bytes = state.attachment_max_bytes;
    let max_bytes_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if req.size_bytes > max_bytes_u64 {
        return Err(ApiError::invalid_request(
            "size_bytes exceeds ATTACHMENT_MAX_BYTES",
        ));
    }
    let size_bytes_i64 = i64::try_from(req.size_bytes)
        .map_err(|_| ApiError::invalid_request("size_bytes invalid"))?;

    let ciphertext = decode_b64(
        "ciphertext_b64",
        &req.ciphertext_b64,
        max_bytes.saturating_add(ATTACHMENT_CIPHERTEXT_OVERHEAD_BYTES),
    )?;
    let sha256 = decode_b64_exact("sha256_b64", &req.sha256_b64, SHA256_LEN)?;

    let pool = state.require_db()?;
    require_member(fetch_member(pool, vault_id, user.account_id).await?, true)?;
    let _vault = fetch_vault(pool, vault_id)
        .await?
        .filter(|v| v.deleted_at.is_none())
        .ok_or_else(ApiError::not_found)?;
    let item_exists: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM items WHERE id = $1 AND vault_id = $2 AND deleted_at IS NULL",
    )
    .bind(item_id)
    .bind(vault_id)
    .fetch_optional(pool)
    .await?;
    if item_exists.is_none() {
        return Err(ApiError::not_found());
    }

    let inserted: Result<AttachmentMetaRow, sqlx::Error> = sqlx::query_as(
        "INSERT INTO attachments (id, item_id, vault_id, key_version, ciphertext, size_bytes, sha256)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, item_id, vault_id, key_version, size_bytes, sha256, created_at",
    )
    .bind(req.id)
    .bind(item_id)
    .bind(vault_id)
    .bind(key_version)
    .bind(&ciphertext)
    .bind(size_bytes_i64)
    .bind(&sha256)
    .fetch_one(pool)
    .await;
    let row = match inserted {
        Ok(row) => row,
        Err(err) if is_unique_violation(&err) => {
            return Err(ApiError::already_exists("attachment id already exists"));
        }
        Err(err) => return Err(ApiError::from(err)),
    };

    Ok((
        StatusCode::CREATED,
        Json(AttachmentMetadataResponse::from(row)),
    ))
}

pub(crate) async fn list_attachments(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((vault_id_raw, item_id_raw)): Path<(String, String)>,
) -> Result<Json<AttachmentListResponse>, ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    let item_id = parse_path_uuid(&item_id_raw, "item_id")?;
    let pool = state.require_db()?;

    require_member(fetch_member(pool, vault_id, user.account_id).await?, false)?;
    let _vault = fetch_vault(pool, vault_id)
        .await?
        .filter(|v| v.deleted_at.is_none())
        .ok_or_else(ApiError::not_found)?;
    let item_exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM items WHERE id = $1 AND vault_id = $2")
            .bind(item_id)
            .bind(vault_id)
            .fetch_optional(pool)
            .await?;
    if item_exists.is_none() {
        return Err(ApiError::not_found());
    }

    let rows: Vec<AttachmentMetaRow> = sqlx::query_as(
        "SELECT id, item_id, vault_id, key_version, size_bytes, sha256, created_at
         FROM attachments
         WHERE item_id = $1 AND vault_id = $2
         ORDER BY created_at ASC, id ASC",
    )
    .bind(item_id)
    .bind(vault_id)
    .fetch_all(pool)
    .await?;

    Ok(Json(AttachmentListResponse {
        attachments: rows
            .into_iter()
            .map(AttachmentMetadataResponse::from)
            .collect(),
    }))
}

pub(crate) async fn download_attachment(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((vault_id_raw, item_id_raw, attachment_id_raw)): Path<(String, String, String)>,
) -> Result<Json<AttachmentDownloadResponse>, ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    let item_id = parse_path_uuid(&item_id_raw, "item_id")?;
    let attachment_id = parse_path_uuid(&attachment_id_raw, "attachment_id")?;
    let pool = state.require_db()?;

    require_member(fetch_member(pool, vault_id, user.account_id).await?, false)?;
    let _vault = fetch_vault(pool, vault_id)
        .await?
        .filter(|v| v.deleted_at.is_none())
        .ok_or_else(ApiError::not_found)?;

    let row: Option<AttachmentFullRow> = sqlx::query_as(
        "SELECT id, item_id, vault_id, key_version, size_bytes, sha256, ciphertext, created_at
         FROM attachments
         WHERE id = $1 AND item_id = $2 AND vault_id = $3",
    )
    .bind(attachment_id)
    .bind(item_id)
    .bind(vault_id)
    .fetch_optional(pool)
    .await?;
    let row = row.ok_or_else(ApiError::not_found)?;

    Ok(Json(AttachmentDownloadResponse {
        id: row.id,
        item_id: row.item_id,
        vault_id: row.vault_id,
        key_version: key_version_to_u32(row.key_version),
        size_bytes: size_bytes_to_u64(row.size_bytes),
        sha256_b64: encode_b64(&row.sha256),
        ciphertext_b64: encode_b64(&row.ciphertext),
        created_at: row.created_at,
    }))
}

pub(crate) async fn delete_attachment(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((vault_id_raw, item_id_raw, attachment_id_raw)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let vault_id = parse_path_uuid(&vault_id_raw, "vault_id")?;
    let item_id = parse_path_uuid(&item_id_raw, "item_id")?;
    let attachment_id = parse_path_uuid(&attachment_id_raw, "attachment_id")?;
    let pool = state.require_db()?;

    require_member(fetch_member(pool, vault_id, user.account_id).await?, true)?;
    let _vault = fetch_vault(pool, vault_id)
        .await?
        .filter(|v| v.deleted_at.is_none())
        .ok_or_else(ApiError::not_found)?;

    let deleted =
        sqlx::query("DELETE FROM attachments WHERE id = $1 AND item_id = $2 AND vault_id = $3")
            .bind(attachment_id)
            .bind(item_id)
            .bind(vault_id)
            .execute(pool)
            .await?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }

    Ok(StatusCode::NO_CONTENT)
}
