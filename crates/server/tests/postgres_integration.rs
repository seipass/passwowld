#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unnecessary_literal_unwrap,
    clippy::expect_fun_call,
    clippy::type_complexity
)]

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use passwowld_core_crypto::{
    AccountKey, Argon2Params, AttachmentAad, IdentityKeypair, ItemAad, ItemKey, SecretKey,
    VaultAad, VaultKey, WrapAad, client_login_start, client_register_start, decrypt_attachment,
    derive_root_secrets, encrypt_attachment, open_shared_vault_key, seal_vault_key_for_recipient,
    sha256_digest, unwrap_identity_keypair, unwrap_key, wrap_identity_keypair, wrap_key,
};
use passwowld_core_sync::{
    AccountPublicKeyResponse, AddVaultMemberRequest, ApiErrorResponse, AttachmentDownloadResponse,
    AttachmentListResponse, AttachmentMetadataResponse, AttachmentUploadRequest,
    AuthenticatedLoginResponse, ConflictResponse, EncryptedItemEnvelope, EncryptedVaultEnvelope,
    InitialVaultRequest, ItemRevisionsResponse, ItemUpsertRequest, Login2faRequest,
    LoginFinishRequest, LoginFinishResponse, LoginPrepareRequest, LoginPrepareResponse,
    LoginStartRequest, LoginStartResponse, LogoutRequest, PasswordChangeFinishRequest,
    PasswordChangeFinishResponse, PasswordChangePrepareResponse, PasswordChangeStartRequest,
    PasswordChangeStartResponse, RefreshRequest, RefreshResponse, RegisterFinishRequest,
    RegisterFinishResponse, RegisterPrepareRequest, RegisterPrepareResponse, RegisterStartRequest,
    RegisterStartResponse, RevokeSessionsResponse, RotateVaultKeyMemberWrap, RotateVaultKeyRequest,
    SessionsListResponse, SyncPullResponse, TotpConfirmRequest, TotpConfirmResponse,
    TotpDisableRequest, TotpSetupResponse, TrashListResponse, TwoFactorStatusResponse,
    UpdateVaultMemberRoleRequest, VaultCreateRequest, VaultMemberInfo, VaultMembersResponse,
};
use passwowld_core_vault::{
    Item, ItemKind, LoginData, SCHEMA_VERSION_V1, VaultMetadata, decrypt_item,
    decrypt_vault_metadata, encrypt_item, encrypt_vault_metadata,
};
use passwowld_server::{AppState, build_router};
use serde::{Serialize, de::DeserializeOwned};
use sha1::Sha1;
use sqlx::{PgPool, Row, postgres::PgPoolOptions};
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires live PostgreSQL instance via DATABASE_URL"]
async fn migrations_constraints_and_healthz_work_against_postgres() {
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for postgres integration");

    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .expect("connect to postgres");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("run initial postgres migrations");

    // 1. Verify /healthz reports connected PostgreSQL.
    let app = build_router(Arc::new(AppState::for_test(Some(pool.clone()))));
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 16)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["database"], "connected");

    // 2. Verify schema integrity & CHECK constraints inside a rolled-back transaction.
    let mut tx = pool.begin().await.expect("begin transaction");

    let account_id = Uuid::now_v7();
    let bad_salt = vec![0u8; 8]; // must be 16 bytes
    let bad_insert = sqlx::query(
        r#"
        INSERT INTO accounts (
            id, email_normalized, account_salt,
            argon2_memory_kib, argon2_iterations, argon2_parallelism,
            opaque_password_file, wrapped_account_key,
            identity_x25519_pub, identity_ed25519_pub, wrapped_identity_priv
        ) VALUES ($1, $2, $3, 65536, 3, 4, $4, $4, $4, $4, $4)
        "#,
    )
    .bind(account_id)
    .bind(format!("bad-salt-{account_id}@example.com"))
    .bind(&bad_salt)
    .bind(vec![1u8; 32])
    .execute(&mut *tx)
    .await;
    assert!(
        bad_insert.is_err(),
        "account_salt shorter than 16 bytes must violate CHECK constraint"
    );
    tx.rollback().await.unwrap();

    // 3. Valid chain & monotonic global_sync_seq verification.
    let mut tx = pool.begin().await.expect("begin valid transaction");
    let valid_salt = vec![0x11u8; 16];
    let blob = vec![0xAAu8; 48];
    let vault_id = Uuid::now_v7();
    let item_id = Uuid::now_v7();
    let rev_id = Uuid::now_v7();

    sqlx::query(
        r#"
        INSERT INTO accounts (
            id, email_normalized, account_salt,
            argon2_memory_kib, argon2_iterations, argon2_parallelism,
            opaque_password_file, wrapped_account_key,
            identity_x25519_pub, identity_ed25519_pub, wrapped_identity_priv
        ) VALUES ($1, $2, $3, 65536, 3, 4, $4, $4, $4, $4, $4)
        "#,
    )
    .bind(account_id)
    .bind(format!("ok-{account_id}@example.com"))
    .bind(&valid_salt)
    .bind(&blob)
    .execute(&mut *tx)
    .await
    .expect("insert valid account");

    let vault_seq: i64 = sqlx::query(
        "INSERT INTO vaults (id, owner_account_id, ciphertext) VALUES ($1, $2, $3) RETURNING sync_seq",
    )
    .bind(vault_id)
    .bind(account_id)
    .bind(&blob)
    .fetch_one(&mut *tx)
    .await
    .expect("insert valid vault")
    .get("sync_seq");

    let member_seq: i64 = sqlx::query(
        "INSERT INTO vault_members (vault_id, account_id, role, wrapped_vault_key) VALUES ($1, $2, 'owner', $3) RETURNING sync_seq",
    )
    .bind(vault_id)
    .bind(account_id)
    .bind(&blob)
    .fetch_one(&mut *tx)
    .await
    .expect("insert valid vault member")
    .get("sync_seq");

    let item_seq: i64 = sqlx::query(
        "INSERT INTO items (id, vault_id, wrapped_item_key, ciphertext, revision) VALUES ($1, $2, $3, $3, 1) RETURNING sync_seq",
    )
    .bind(item_id)
    .bind(vault_id)
    .bind(&blob)
    .fetch_one(&mut *tx)
    .await
    .expect("insert valid item")
    .get("sync_seq");

    assert!(vault_seq < member_seq && member_seq < item_seq);

    sqlx::query(
        "INSERT INTO item_revisions (id, item_id, vault_id, revision, key_version, wrapped_item_key, ciphertext) VALUES ($1, $2, $3, 1, 1, $4, $4)",
    )
    .bind(rev_id)
    .bind(item_id)
    .bind(vault_id)
    .bind(&blob)
    .execute(&mut *tx)
    .await
    .expect("insert valid item_revision");

    tx.rollback().await.unwrap();
}

// ---------------------------------------------------------------------------
// Phase 1A end-to-end vertical slice
// ---------------------------------------------------------------------------

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn unb64(value: &str) -> Vec<u8> {
    STANDARD.decode(value).expect("valid base64 in response")
}

async fn request<Req: Serialize>(
    app: &axum::Router,
    method: &str,
    uri: &str,
    access_token: Option<&str>,
    body: Option<&Req>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = access_token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let body = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(serde_json::to_vec(value).expect("serialize request"))
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).expect("build request"))
        .await
        .expect("oneshot request");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .expect("read response body");
    (status, bytes.to_vec())
}

async fn request_json<Req: Serialize, Resp: DeserializeOwned>(
    app: &axum::Router,
    method: &str,
    uri: &str,
    access_token: Option<&str>,
    body: Option<&Req>,
) -> (StatusCode, Resp) {
    let (status, bytes) = request(app, method, uri, access_token, body).await;
    let parsed: Resp = serde_json::from_slice(&bytes).unwrap_or_else(|err| {
        // expect is allowed in tests; panic! is denied workspace-wide.
        Err::<Resp, _>(err).expect(&format!(
            "parse response for {method} {uri} (status {status}); body: {}",
            String::from_utf8_lossy(&bytes)
        ))
    });
    (status, parsed)
}

fn derive(
    email: &str,
    master_password: &str,
    secret_key: &SecretKey,
    salt_b64: &str,
    argon2: &passwowld_core_sync::Argon2ParamsDto,
) -> passwowld_core_crypto::DerivedRootSecrets {
    let salt: [u8; 16] = unb64(salt_b64).try_into().expect("16-byte account salt");
    derive_root_secrets(
        email,
        master_password,
        secret_key,
        &salt,
        Argon2Params {
            memory_kib: argon2.memory_kib,
            iterations: argon2.iterations,
            parallelism: argon2.parallelism,
        },
    )
    .expect("2SKD derivation")
}

struct TestClient {
    account_id: Uuid,
    access_token: String,
    refresh_token: String,
    account_key: AccountKey,
    identity: IdentityKeypair,
}

/// Full OPAQUE login as a fresh client; unwraps the account key and
/// identity keypair from the login bundle.
async fn login_client(
    app: &axum::Router,
    email: &str,
    master_password: &str,
    secret_key: &SecretKey,
) -> TestClient {
    let (status, prepare): (StatusCode, LoginPrepareResponse) = request_json(
        app,
        "POST",
        "/v1/auth/login/prepare",
        None,
        Some(&LoginPrepareRequest {
            email: email.to_owned(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let root = derive(
        email,
        master_password,
        secret_key,
        &prepare.account_salt_b64,
        &prepare.argon2,
    );

    let (login_state, credential_request) =
        client_login_start(&root.opaque_password_key).expect("client login start");
    let (status, start): (StatusCode, LoginStartResponse) = request_json(
        app,
        "POST",
        "/v1/auth/login/start",
        None,
        Some(&LoginStartRequest {
            email: email.to_owned(),
            credential_request_b64: b64(&credential_request),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (credential_finalization, _session_key) = login_state
        .finish(
            &root.opaque_password_key,
            &unb64(&start.credential_response_b64),
        )
        .expect("client login finish");
    let (status, finish): (StatusCode, LoginFinishResponse) = request_json(
        app,
        "POST",
        "/v1/auth/login/finish",
        None,
        Some(&LoginFinishRequest {
            login_id: start.login_id,
            credential_finalization_b64: b64(&credential_finalization),
            device_name: "integration-test".to_owned(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let finish = match finish {
        LoginFinishResponse::Authenticated(payload) => payload,
        LoginFinishResponse::Requires2fa { .. } => {
            unreachable!("login_client expects an account without 2FA enabled")
        }
    };

    let account_key = AccountKey::try_from_slice(
        unwrap_key(
            root.master_key.as_symmetric(),
            &unb64(&finish.wrapped_account_key_b64),
            &WrapAad {
                purpose: "account_key",
                entity_id: finish.account_id,
                key_version: finish.account_key_version,
            },
        )
        .expect("unwrap account key")
        .as_bytes(),
    )
    .expect("account key length");
    let identity = unwrap_identity_keypair(
        &account_key,
        &unb64(&finish.wrapped_identity_priv_b64),
        finish.account_id,
        finish.account_key_version,
    )
    .expect("unwrap identity keypair");
    assert_eq!(
        identity.x25519_public_key().as_slice(),
        unb64(&finish.identity_x25519_pub_b64).as_slice()
    );
    assert_eq!(
        identity.ed25519_public_key().as_slice(),
        unb64(&finish.identity_ed25519_pub_b64).as_slice()
    );

    TestClient {
        account_id: finish.account_id,
        access_token: finish.access_token,
        refresh_token: finish.refresh_token,
        account_key,
        identity,
    }
}

fn decrypt_vault_envelope(
    envelope: &EncryptedVaultEnvelope,
    account_key: &AccountKey,
) -> VaultMetadata {
    let vault_key = VaultKey::try_from_slice(
        unwrap_key(
            account_key.as_symmetric(),
            &unb64(&envelope.wrapped_vault_key_b64),
            &WrapAad {
                purpose: "vault_key",
                entity_id: envelope.id,
                key_version: envelope.key_version,
            },
        )
        .expect("unwrap vault key")
        .as_bytes(),
    )
    .expect("vault key length");
    decrypt_vault_metadata(
        &unb64(&envelope.ciphertext_b64),
        &vault_key,
        VaultAad {
            vault_id: envelope.id,
            key_version: envelope.key_version,
            revision: envelope.revision,
        },
    )
    .expect("decrypt vault metadata")
}

fn decrypt_item_envelope(envelope: &EncryptedItemEnvelope, vault_key: &VaultKey) -> Item {
    let item_key = ItemKey::try_from_slice(
        unwrap_key(
            vault_key.as_symmetric(),
            &unb64(&envelope.wrapped_item_key_b64),
            &WrapAad {
                purpose: "item_key",
                entity_id: envelope.id,
                key_version: envelope.key_version,
            },
        )
        .expect("unwrap item key")
        .as_bytes(),
    )
    .expect("item key length");
    decrypt_item(
        &unb64(&envelope.ciphertext_b64),
        &item_key,
        ItemAad {
            vault_id: envelope.vault_id,
            item_id: envelope.id,
            key_version: envelope.key_version,
            revision: envelope.revision,
        },
    )
    .expect("decrypt item")
}

fn vault_metadata(id: Uuid, name: &str) -> VaultMetadata {
    let now = OffsetDateTime::now_utc();
    VaultMetadata {
        schema_version: SCHEMA_VERSION_V1,
        id,
        name: name.to_owned(),
        icon: None,
        color: None,
        created_at: now,
        updated_at: now,
    }
}

fn login_item(id: Uuid, vault_id: Uuid, title: &str, password: &str) -> Item {
    let now = OffsetDateTime::now_utc();
    Item {
        schema_version: SCHEMA_VERSION_V1,
        id,
        vault_id,
        title: title.to_owned(),
        favorite: false,
        tags: vec![],
        notes: None,
        custom_fields: vec![],
        kind: ItemKind::Login(LoginData {
            username: Some("alice".to_owned()),
            email: None,
            password: Some(password.to_owned()),
            urls: vec![],
            totp: None,
            passkeys: vec![],
        }),
        password_history: vec![],
        attachments: vec![],
        created_at: now,
        updated_at: now,
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

#[tokio::test]
#[ignore = "requires live PostgreSQL instance via DATABASE_URL"]
async fn phase_1a_end_to_end_vertical_slice() {
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for postgres integration");
    let pool: PgPool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .expect("connect to postgres");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("run postgres migrations");

    let app = build_router(Arc::new(AppState::for_test(Some(pool.clone()))));

    // Unique identity + plaintext markers that must never reach the DB.
    let suffix = Uuid::now_v7().simple().to_string();
    let email = format!("e2e-{suffix}@example.com");
    let master_password = format!("MarkerMasterPassword-{suffix}!");
    let initial_vault_name = format!("MarkerInitialVault-{suffix}");
    let vault_name = format!("MarkerVault-{suffix}");
    let item_title = format!("MarkerItemTitle-{suffix}");
    let item_password = format!("MarkerItemPassword-{suffix}");
    let item_title_v2 = format!("MarkerItemTitleV2-{suffix}");
    let item_password_v2 = format!("MarkerItemPasswordV2-{suffix}");
    let secret_key = SecretKey::generate();
    let secret_key_formatted = secret_key.to_formatted_string();

    // -- Register: prepare -> start -> finish ------------------------------
    let (status, prepare): (StatusCode, RegisterPrepareResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/register/prepare",
        None,
        Some(&RegisterPrepareRequest {
            email: email.clone(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // for_test advertises fast Argon2 parameters.
    assert_eq!(prepare.argon2.memory_kib, 1024);
    let account_id = prepare.account_id;
    let root = derive(
        &email,
        &master_password,
        &secret_key,
        &prepare.account_salt_b64,
        &prepare.argon2,
    );

    let (registration_state, registration_request) =
        client_register_start(&root.opaque_password_key).expect("client register start");
    let (status, start): (StatusCode, RegisterStartResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/register/start",
        None,
        Some(&RegisterStartRequest {
            registration_id: prepare.registration_id,
            registration_request_b64: b64(&registration_request),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let registration_upload = registration_state
        .finish(
            &root.opaque_password_key,
            &unb64(&start.registration_response_b64),
        )
        .expect("client register finish");

    let account_key = AccountKey::generate();
    let wrapped_account_key = wrap_key(
        root.master_key.as_symmetric(),
        account_key.as_symmetric(),
        &WrapAad {
            purpose: "account_key",
            entity_id: account_id,
            key_version: 1,
        },
    )
    .expect("wrap account key");
    let identity = IdentityKeypair::generate();
    let wrapped_identity =
        wrap_identity_keypair(&account_key, &identity, account_id, 1).expect("wrap identity");

    let initial_vault_id = Uuid::now_v7();
    let initial_vault_key = VaultKey::generate();
    let initial_vault_ciphertext = encrypt_vault_metadata(
        &vault_metadata(initial_vault_id, &initial_vault_name),
        &initial_vault_key,
        1,
        1,
    )
    .expect("encrypt initial vault");
    let wrapped_initial_vault_key = wrap_key(
        account_key.as_symmetric(),
        initial_vault_key.as_symmetric(),
        &WrapAad {
            purpose: "vault_key",
            entity_id: initial_vault_id,
            key_version: 1,
        },
    )
    .expect("wrap initial vault key");

    let (status, finish): (StatusCode, RegisterFinishResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/register/finish",
        None,
        Some(&RegisterFinishRequest {
            registration_id: prepare.registration_id,
            registration_upload_b64: b64(&registration_upload),
            wrapped_account_key_b64: b64(&wrapped_account_key),
            account_key_version: 1,
            identity_x25519_pub_b64: b64(&identity.x25519_public_key()),
            identity_ed25519_pub_b64: b64(&identity.ed25519_public_key()),
            wrapped_identity_priv_b64: b64(&wrapped_identity),
            initial_vault: InitialVaultRequest {
                id: initial_vault_id,
                key_version: 1,
                wrapped_vault_key_b64: b64(&wrapped_initial_vault_key),
                ciphertext_b64: b64(&initial_vault_ciphertext),
            },
            kdf_version: Some(1),
            wrapped_account_key_recovery_b64: None,
            recovery_key_verifier_b64: None,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(finish.account_id, account_id);
    assert_eq!(finish.vault_id, initial_vault_id);

    // -- Login as a second client ------------------------------------------
    let client = login_client(&app, &email, &master_password, &secret_key).await;
    assert_eq!(client.account_id, account_id);
    assert_eq!(
        client.identity.x25519_public_key(),
        identity.x25519_public_key()
    );

    // -- Create a second vault + item --------------------------------------
    let vault_id = Uuid::now_v7();
    let vault_key = VaultKey::generate();
    let wrapped_vault_key = wrap_key(
        client.account_key.as_symmetric(),
        vault_key.as_symmetric(),
        &WrapAad {
            purpose: "vault_key",
            entity_id: vault_id,
            key_version: 1,
        },
    )
    .expect("wrap vault key");
    let (status, vault_envelope): (StatusCode, EncryptedVaultEnvelope) = request_json(
        &app,
        "POST",
        "/v1/vaults",
        Some(&client.access_token),
        Some(&VaultCreateRequest {
            id: vault_id,
            key_version: 1,
            wrapped_vault_key_b64: b64(&wrapped_vault_key),
            ciphertext_b64: b64(&encrypt_vault_metadata(
                &vault_metadata(vault_id, &vault_name),
                &vault_key,
                1,
                1,
            )
            .expect("encrypt vault")),
            expected_revision: 0,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(vault_envelope.revision, 1);

    let item_id = Uuid::now_v7();
    let item_key = ItemKey::generate();
    let wrapped_item_key = wrap_key(
        vault_key.as_symmetric(),
        item_key.as_symmetric(),
        &WrapAad {
            purpose: "item_key",
            entity_id: item_id,
            key_version: 1,
        },
    )
    .expect("wrap item key");
    let item_uri = format!("/v1/vaults/{vault_id}/items");
    let create_item_req = ItemUpsertRequest {
        id: item_id,
        key_version: 1,
        wrapped_item_key_b64: b64(&wrapped_item_key),
        ciphertext_b64: b64(&encrypt_item(
            &login_item(item_id, vault_id, &item_title, &item_password),
            &item_key,
            1,
            1,
        )
        .expect("encrypt item")),
        expected_revision: 0,
    };
    let (status, item_envelope): (StatusCode, EncryptedItemEnvelope) = request_json(
        &app,
        "POST",
        &item_uri,
        Some(&client.access_token),
        Some(&create_item_req),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(item_envelope.revision, 1);

    // Duplicate create is a 409 already_exists.
    let (status, error): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "POST",
        &item_uri,
        Some(&client.access_token),
        Some(&create_item_req),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error.code, "already_exists");

    // -- Sync since=0 and decrypt on the second client ---------------------
    let (status, sync): (StatusCode, SyncPullResponse) = request_json(
        &app,
        "GET",
        "/v1/sync?since=0&limit=500",
        Some(&client.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!sync.has_more);
    assert!(sync.server_sync_seq > 0);

    let synced_initial = sync
        .vaults
        .iter()
        .find(|v| v.id == initial_vault_id)
        .expect("initial vault in sync");
    assert_eq!(
        decrypt_vault_envelope(synced_initial, &client.account_key).name,
        initial_vault_name
    );
    let synced_vault = sync
        .vaults
        .iter()
        .find(|v| v.id == vault_id)
        .expect("vault in sync");
    assert_eq!(
        decrypt_vault_envelope(synced_vault, &client.account_key).name,
        vault_name
    );
    let synced_item = sync
        .items
        .iter()
        .find(|i| i.id == item_id)
        .expect("item in sync");
    let decrypted = decrypt_item_envelope(synced_item, &vault_key);
    assert_eq!(decrypted.title, item_title);
    assert!(matches!(decrypted.kind, ItemKind::Login(_)));
    if let ItemKind::Login(login) = &decrypted.kind {
        assert_eq!(login.password.as_deref(), Some(item_password.as_str()));
    }
    let first_cursor = sync.server_sync_seq;

    // -- Optimistic locking: stale update 409, correct update archives -----
    let item_put_uri = format!("/v1/vaults/{vault_id}/items/{item_id}");
    let (status, conflict): (StatusCode, ConflictResponse) = request_json(
        &app,
        "PUT",
        &item_put_uri,
        Some(&client.access_token),
        Some(&ItemUpsertRequest {
            id: item_id,
            key_version: 1,
            wrapped_item_key_b64: b64(&wrapped_item_key),
            ciphertext_b64: b64(&encrypt_item(
                &login_item(item_id, vault_id, &item_title_v2, &item_password_v2),
                &item_key,
                1,
                8,
            )
            .expect("encrypt stale item update")),
            expected_revision: 7,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict.code, "revision_conflict");
    assert_eq!(conflict.current_item.revision, 1);

    let (status, updated): (StatusCode, EncryptedItemEnvelope) = request_json(
        &app,
        "PUT",
        &item_put_uri,
        Some(&client.access_token),
        Some(&ItemUpsertRequest {
            id: item_id,
            key_version: 1,
            wrapped_item_key_b64: b64(&wrapped_item_key),
            ciphertext_b64: b64(&encrypt_item(
                &login_item(item_id, vault_id, &item_title_v2, &item_password_v2),
                &item_key,
                1,
                2,
            )
            .expect("encrypt item update")),
            expected_revision: 1,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated.revision, 2);

    let archived: Vec<i64> = sqlx::query_scalar(
        "SELECT revision FROM item_revisions WHERE item_id = $1 ORDER BY revision",
    )
    .bind(item_id)
    .fetch_all(&pool)
    .await
    .expect("query item_revisions");
    assert_eq!(archived, vec![1]);

    // Resync from the first cursor sees exactly the new revision.
    let (status, sync2): (StatusCode, SyncPullResponse) = request_json(
        &app,
        "GET",
        &format!("/v1/sync?since={first_cursor}"),
        Some(&client.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let resynced_item = sync2
        .items
        .iter()
        .find(|i| i.id == item_id)
        .expect("updated item in resync");
    assert_eq!(resynced_item.revision, 2);
    assert_eq!(
        decrypt_item_envelope(resynced_item, &vault_key).title,
        item_title_v2
    );

    // -- Refresh rotation, reuse detection, family revocation --------------
    let (status, rotated): (StatusCode, RefreshResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        None,
        Some(&RefreshRequest {
            refresh_token: client.refresh_token.clone(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(rotated.refresh_token, client.refresh_token);

    // Reusing the rotated-out token is detected...
    let (status, error): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        None,
        Some(&RefreshRequest {
            refresh_token: client.refresh_token.clone(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error.code, "refresh_token_reuse_detected");

    // ...and the whole family is revoked: successor refresh and access
    // tokens are both rejected.
    let (status, _error): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        None,
        Some(&RefreshRequest {
            refresh_token: rotated.refresh_token.clone(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _error): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "GET",
        "/v1/sync?since=0",
        Some(&rotated.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // -- Login again, logout, access token rejected -------------------------
    let client2 = login_client(&app, &email, &master_password, &secret_key).await;
    let (status, _body) = request(
        &app,
        "POST",
        "/v1/auth/logout",
        Some(&client2.access_token),
        Some(&LogoutRequest {
            refresh_token: Some(client2.refresh_token.clone()),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _error): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "GET",
        "/v1/sync?since=0",
        Some(&client2.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _error): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        None,
        Some(&RefreshRequest {
            refresh_token: client2.refresh_token.clone(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // -- Zero-knowledge: no plaintext markers anywhere in the DB ------------
    let mut stored_bytes: Vec<u8> = Vec::new();
    let account_blobs: Vec<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> =
        sqlx::query_as(
            "SELECT account_salt, opaque_password_file, wrapped_account_key,
                    identity_x25519_pub, identity_ed25519_pub, wrapped_identity_priv
             FROM accounts WHERE id = $1",
        )
        .bind(account_id)
        .fetch_all(&pool)
        .await
        .expect("query account blobs");
    for (a, b, c, d, e, f) in account_blobs {
        for blob in [a, b, c, d, e, f] {
            stored_bytes.extend_from_slice(&blob);
        }
    }
    let vault_blobs: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT ciphertext FROM vaults WHERE owner_account_id = $1")
            .bind(account_id)
            .fetch_all(&pool)
            .await
            .expect("query vault blobs");
    for blob in vault_blobs {
        stored_bytes.extend_from_slice(&blob);
    }
    let item_blobs: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT i.wrapped_item_key, i.ciphertext FROM items i
         JOIN vaults v ON v.id = i.vault_id WHERE v.owner_account_id = $1",
    )
    .bind(account_id)
    .fetch_all(&pool)
    .await
    .expect("query item blobs");
    for (wrapped, ciphertext) in item_blobs {
        stored_bytes.extend_from_slice(&wrapped);
        stored_bytes.extend_from_slice(&ciphertext);
    }
    let revision_blobs: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT wrapped_item_key, ciphertext FROM item_revisions WHERE vault_id = $1",
    )
    .bind(vault_id)
    .fetch_all(&pool)
    .await
    .expect("query revision blobs");
    for (wrapped, ciphertext) in revision_blobs {
        stored_bytes.extend_from_slice(&wrapped);
        stored_bytes.extend_from_slice(&ciphertext);
    }
    let session_hashes: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT refresh_token_hash FROM sessions WHERE account_id = $1")
            .bind(account_id)
            .fetch_all(&pool)
            .await
            .expect("query session hashes");
    for hash in session_hashes {
        stored_bytes.extend_from_slice(&hash);
    }

    for marker in [
        initial_vault_name.as_str(),
        vault_name.as_str(),
        item_title.as_str(),
        item_password.as_str(),
        item_title_v2.as_str(),
        item_password_v2.as_str(),
        master_password.as_str(),
        secret_key_formatted.as_str(),
        client.refresh_token.as_str(),
        client2.refresh_token.as_str(),
    ] {
        assert!(
            !contains_bytes(&stored_bytes, marker.as_bytes()),
            "plaintext marker leaked into database: {marker}"
        );
    }

    // -- Registration-disabled gate -----------------------------------------
    let mut disabled_state = AppState::for_test(Some(pool.clone()));
    disabled_state.registration_enabled = false;
    let disabled_app = build_router(Arc::new(disabled_state));
    let (status, error): (StatusCode, ApiErrorResponse) = request_json(
        &disabled_app,
        "POST",
        "/v1/auth/register/prepare",
        None,
        Some(&RegisterPrepareRequest {
            email: format!("nobody-{suffix}@example.com"),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error.code, "registration_disabled");

    // -- Unknown-email login: same shape, finish fails ----------------------
    let unknown_email = format!("unknown-{suffix}@example.com");
    let (status, prepare): (StatusCode, LoginPrepareResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/login/prepare",
        None,
        Some(&LoginPrepareRequest {
            email: unknown_email.clone(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unb64(&prepare.account_salt_b64).len(), 16);
    assert_eq!(prepare.argon2.memory_kib, 1024);

    let unknown_root = derive(
        &unknown_email,
        "whatever-password",
        &SecretKey::generate(),
        &prepare.account_salt_b64,
        &prepare.argon2,
    );
    let (login_state, credential_request) =
        client_login_start(&unknown_root.opaque_password_key).expect("client login start");
    let (status, start): (StatusCode, LoginStartResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/login/start",
        None,
        Some(&LoginStartRequest {
            email: unknown_email.clone(),
            credential_request_b64: b64(&credential_request),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // The client cannot complete OPAQUE against the fake password file.
    assert!(
        login_state
            .finish(
                &unknown_root.opaque_password_key,
                &unb64(&start.credential_response_b64),
            )
            .is_err()
    );
    // And a forged finalization is rejected with invalid_credentials.
    let (status, error): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/login/finish",
        None,
        Some(&LoginFinishRequest {
            login_id: start.login_id,
            credential_finalization_b64: b64(&[0u8; 64]),
            device_name: "integration-test".to_owned(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error.code, "invalid_credentials");

    // -- Cleanup -------------------------------------------------------------
    sqlx::query("DELETE FROM accounts WHERE id = $1")
        .bind(account_id)
        .execute(&pool)
        .await
        .expect("cleanup delete account");
    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts WHERE id = $1")
        .bind(account_id)
        .fetch_one(&pool)
        .await
        .expect("verify cleanup");
    assert_eq!(remaining, 0);
}

// ---------------------------------------------------------------------------
// SSE metadata isolation: sync_available goes only to vault members
// ---------------------------------------------------------------------------

/// Registers a fresh account (with its initial vault) and logs in,
/// returning the client plus the initial vault id/key.
async fn register_and_login(
    app: &axum::Router,
    email: &str,
    master_password: &str,
    secret_key: &SecretKey,
) -> (TestClient, Uuid, VaultKey) {
    let (status, prepare): (StatusCode, RegisterPrepareResponse) = request_json(
        app,
        "POST",
        "/v1/auth/register/prepare",
        None,
        Some(&RegisterPrepareRequest {
            email: email.to_owned(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let account_id = prepare.account_id;
    let root = derive(
        email,
        master_password,
        secret_key,
        &prepare.account_salt_b64,
        &prepare.argon2,
    );
    let (registration_state, registration_request) =
        client_register_start(&root.opaque_password_key).expect("client register start");
    let (status, start): (StatusCode, RegisterStartResponse) = request_json(
        app,
        "POST",
        "/v1/auth/register/start",
        None,
        Some(&RegisterStartRequest {
            registration_id: prepare.registration_id,
            registration_request_b64: b64(&registration_request),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let registration_upload = registration_state
        .finish(
            &root.opaque_password_key,
            &unb64(&start.registration_response_b64),
        )
        .expect("client register finish");

    let account_key = AccountKey::generate();
    let wrapped_account_key = wrap_key(
        root.master_key.as_symmetric(),
        account_key.as_symmetric(),
        &WrapAad {
            purpose: "account_key",
            entity_id: account_id,
            key_version: 1,
        },
    )
    .expect("wrap account key");
    let identity = IdentityKeypair::generate();
    let wrapped_identity =
        wrap_identity_keypair(&account_key, &identity, account_id, 1).expect("wrap identity");

    let vault_id = Uuid::now_v7();
    let vault_key = VaultKey::generate();
    let ciphertext =
        encrypt_vault_metadata(&vault_metadata(vault_id, "SSE vault"), &vault_key, 1, 1)
            .expect("encrypt initial vault");
    let wrapped_vault_key = wrap_key(
        account_key.as_symmetric(),
        vault_key.as_symmetric(),
        &WrapAad {
            purpose: "vault_key",
            entity_id: vault_id,
            key_version: 1,
        },
    )
    .expect("wrap initial vault key");

    let (status, finish): (StatusCode, RegisterFinishResponse) = request_json(
        app,
        "POST",
        "/v1/auth/register/finish",
        None,
        Some(&RegisterFinishRequest {
            registration_id: prepare.registration_id,
            registration_upload_b64: b64(&registration_upload),
            wrapped_account_key_b64: b64(&wrapped_account_key),
            account_key_version: 1,
            identity_x25519_pub_b64: b64(&identity.x25519_public_key()),
            identity_ed25519_pub_b64: b64(&identity.ed25519_public_key()),
            wrapped_identity_priv_b64: b64(&wrapped_identity),
            initial_vault: InitialVaultRequest {
                id: vault_id,
                key_version: 1,
                wrapped_vault_key_b64: b64(&wrapped_vault_key),
                ciphertext_b64: b64(&ciphertext),
            },
            kdf_version: Some(1),
            wrapped_account_key_recovery_b64: None,
            recovery_key_verifier_b64: None,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(finish.vault_id, vault_id);

    let client = login_client(app, email, master_password, secret_key).await;
    (client, vault_id, vault_key)
}

/// Opens a raw TCP SSE connection to `/v1/events` on the test server.
async fn connect_events(addr: std::net::SocketAddr, access_token: &str) -> tokio::net::TcpStream {
    use tokio::io::AsyncWriteExt;
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect events");
    let request = format!(
        "GET /v1/events HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {access_token}\r\naccept: text/event-stream\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write events request");
    stream
}

/// Reads until `needle` appears in the stream or the timeout elapses;
/// returns everything read (empty when nothing arrived in time).
async fn read_until(stream: &mut tokio::net::TcpStream, needle: &str, timeout_ms: u64) -> String {
    use tokio::io::AsyncReadExt;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    let mut collected = String::new();
    let mut buf = [0u8; 4096];
    loop {
        if collected.contains(needle) {
            return collected;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return collected;
        }
        match tokio::time::timeout(remaining, stream.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => return collected,
            Ok(Ok(n)) => collected.push_str(&String::from_utf8_lossy(&buf[..n])),
            Ok(Err(err)) => Err::<(), _>(err).expect("read events stream"),
        }
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL instance via DATABASE_URL"]
async fn sse_sync_available_is_isolated_to_vault_members() {
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for postgres integration");
    let pool: PgPool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .expect("connect to postgres");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("run postgres migrations");

    let app = build_router(Arc::new(AppState::for_test(Some(pool.clone()))));

    // Real TCP server so both SSE streams can be held open concurrently.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let addr = listener.local_addr().expect("test server addr");
    let server_app = app.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, server_app)
            .await
            .expect("serve test app");
    });

    let suffix = Uuid::now_v7().simple().to_string();
    let email_a = format!("sse-a-{suffix}@example.com");
    let email_b = format!("sse-b-{suffix}@example.com");
    let secret_a = SecretKey::generate();
    let secret_b = SecretKey::generate();
    let (client_a, vault_a, vault_key_a) =
        register_and_login(&app, &email_a, "sse-password-a", &secret_a).await;
    let (client_b, _vault_b, _vault_key_b) =
        register_and_login(&app, &email_b, "sse-password-b", &secret_b).await;

    // Both accounts hold an events stream; drain each initial event.
    let mut events_a = connect_events(addr, &client_a.access_token).await;
    let mut events_b = connect_events(addr, &client_b.access_token).await;
    let initial_a = read_until(&mut events_a, "sync_available", 5_000).await;
    assert!(
        initial_a.contains("sync_available"),
        "A initial event: {initial_a:?}"
    );
    let initial_b = read_until(&mut events_b, "sync_available", 5_000).await;
    assert!(
        initial_b.contains("sync_available"),
        "B initial event: {initial_b:?}"
    );

    // A creates an item in its own, non-shared vault.
    let item_id = Uuid::now_v7();
    let item_key = ItemKey::generate();
    let wrapped_item_key = wrap_key(
        vault_key_a.as_symmetric(),
        item_key.as_symmetric(),
        &WrapAad {
            purpose: "item_key",
            entity_id: item_id,
            key_version: 1,
        },
    )
    .expect("wrap item key");
    let (status, item_envelope): (StatusCode, EncryptedItemEnvelope) = request_json(
        &app,
        "POST",
        &format!("/v1/vaults/{vault_a}/items"),
        Some(&client_a.access_token),
        Some(&ItemUpsertRequest {
            id: item_id,
            key_version: 1,
            wrapped_item_key_b64: b64(&wrapped_item_key),
            ciphertext_b64: b64(&encrypt_item(
                &login_item(item_id, vault_a, "SSE item", "sse-item-password"),
                &item_key,
                1,
                1,
            )
            .expect("encrypt item")),
            expected_revision: 0,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // A (the vault member) is notified with the item's sync_seq...
    let notified_a = read_until(
        &mut events_a,
        &format!("\"sync_seq\":{}", item_envelope.sync_seq),
        5_000,
    )
    .await;
    assert!(
        notified_a.contains("sync_available")
            && notified_a.contains(&format!("\"sync_seq\":{}", item_envelope.sync_seq)),
        "A must receive sync_available for its own item, got: {notified_a:?}"
    );

    // ...while B (not a member) learns nothing at all.
    let leaked_b = read_until(&mut events_b, "sync_available", 700).await;
    assert!(
        !leaked_b.contains("sync_available"),
        "B must not receive A's sync metadata, got: {leaked_b:?}"
    );

    server.abort();
    for account_id in [client_a.account_id, client_b.account_id] {
        sqlx::query("DELETE FROM accounts WHERE id = $1")
            .bind(account_id)
            .execute(&pool)
            .await
            .expect("cleanup delete account");
    }
}

// ---------------------------------------------------------------------------
// Phase 1B end-to-end integration tests
// ---------------------------------------------------------------------------

fn decode_base32_rfc4648(input: &str) -> Vec<u8> {
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for ch in input.bytes() {
        let val = match ch {
            b'A'..=b'Z' => u32::from(ch - b'A'),
            b'2'..=b'7' => u32::from(ch - b'2' + 26),
            _ => continue,
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    out
}

fn totp_for_step(secret: &[u8], step: i64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("hmac sha1 key");
    mac.update(&(step as u64).to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0F) as usize;
    let bin = (u32::from(digest[offset] & 0x7F) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    format!("{:06}", bin % 1_000_000)
}

async fn opa_login_start_and_finish(
    app: &axum::Router,
    email: &str,
    password: &str,
    secret_key: &SecretKey,
    device_name: &str,
) -> (StatusCode, Vec<u8>) {
    let (status, prepare): (StatusCode, LoginPrepareResponse) = request_json(
        app,
        "POST",
        "/v1/auth/login/prepare",
        None,
        Some(&LoginPrepareRequest {
            email: email.to_owned(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let root = derive(
        email,
        password,
        secret_key,
        &prepare.account_salt_b64,
        &prepare.argon2,
    );
    let (login_state, credential_request) =
        client_login_start(&root.opaque_password_key).expect("client login start");
    let (status, start): (StatusCode, LoginStartResponse) = request_json(
        app,
        "POST",
        "/v1/auth/login/start",
        None,
        Some(&LoginStartRequest {
            email: email.to_owned(),
            credential_request_b64: b64(&credential_request),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (credential_finalization, _) = match login_state.finish(
        &root.opaque_password_key,
        &unb64(&start.credential_response_b64),
    ) {
        Ok(res) => res,
        Err(_) => return (StatusCode::UNAUTHORIZED, Vec::new()),
    };
    request(
        app,
        "POST",
        "/v1/auth/login/finish",
        None,
        Some(&LoginFinishRequest {
            login_id: start.login_id,
            credential_finalization_b64: b64(&credential_finalization),
            device_name: device_name.to_owned(),
        }),
    )
    .await
}

#[tokio::test]
#[ignore = "requires live PostgreSQL instance via DATABASE_URL"]
async fn phase1b_account_2fa_totp_recovery_and_disable() {
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for postgres integration");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .expect("connect to postgres");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("run postgres migrations");

    let app = build_router(Arc::new(AppState::for_test(Some(pool.clone()))));
    let email = format!("2fa-{}@example.com", Uuid::now_v7().simple());
    let password = "correct-horse-battery-staple";
    let secret_key = SecretKey::generate();
    let (client, _vault_id, _vault_key) =
        register_and_login(&app, &email, password, &secret_key).await;

    // 1. Initially disabled.
    let (status, s0): (StatusCode, TwoFactorStatusResponse) = request_json(
        &app,
        "GET",
        "/v1/auth/2fa/status",
        Some(&client.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!s0.totp_enabled);
    assert_eq!(s0.recovery_codes_remaining, 0);

    // 2. Setup + confirm TOTP.
    let (status, setup): (StatusCode, TotpSetupResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/2fa/totp/setup",
        Some(&client.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(setup.otpauth_uri.starts_with("otpauth://totp/Passwowld:"));
    let totp_secret = decode_base32_rfc4648(&setup.secret_base32);
    assert_eq!(totp_secret.len(), 20);

    let now_step = OffsetDateTime::now_utc().unix_timestamp().div_euclid(30);
    // Use step - 1 to confirm so current step stays unused for login replay test.
    let confirm_code = totp_for_step(&totp_secret, now_step - 1);
    let (status, confirm): (StatusCode, TotpConfirmResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/2fa/totp/confirm",
        Some(&client.access_token),
        Some(&TotpConfirmRequest {
            setup_id: setup.setup_id,
            totp_code: confirm_code.clone(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(confirm.recovery_codes.len(), 10);

    // 3. Login requires 2FA challenge without returning tokens or wrapped keys.
    let (status, body) =
        opa_login_start_and_finish(&app, &email, password, &secret_key, "2fa-device-1").await;
    assert_eq!(status, StatusCode::OK);
    let challenge_val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(challenge_val["status"], "requires_2fa");
    assert!(challenge_val.get("access_token").is_none());
    assert!(challenge_val.get("wrapped_account_key_b64").is_none());
    let challenge_id = Uuid::parse_str(challenge_val["challenge_id"].as_str().unwrap()).unwrap();

    // 4. Wrong code and replayed confirm step are rejected with 401 invalid_2fa_code.
    let (status, err): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/login/2fa",
        None,
        Some(&Login2faRequest {
            challenge_id,
            code: "000000".to_owned(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err.code, "invalid_2fa_code");

    let (status, err): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/login/2fa",
        None,
        Some(&Login2faRequest {
            challenge_id,
            code: confirm_code,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err.code, "invalid_2fa_code");

    // 5. Valid current-step TOTP login succeeds.
    let login_totp = totp_for_step(&totp_secret, now_step);
    let (status, auth_ok): (StatusCode, AuthenticatedLoginResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/login/2fa",
        None,
        Some(&Login2faRequest {
            challenge_id,
            code: login_totp,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(auth_ok.account_id, client.account_id);

    // 6. Recovery code login succeeds once and fails on reuse.
    let (status, body) =
        opa_login_start_and_finish(&app, &email, password, &secret_key, "2fa-device-2").await;
    assert_eq!(status, StatusCode::OK);
    let LoginFinishResponse::Requires2fa { challenge_id, .. } =
        serde_json::from_slice(&body).unwrap()
    else {
        unreachable!("expected requires_2fa");
    };
    let recovery = confirm.recovery_codes[0].clone();
    let (status, _): (StatusCode, AuthenticatedLoginResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/login/2fa",
        None,
        Some(&Login2faRequest {
            challenge_id,
            code: recovery.to_lowercase(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) =
        opa_login_start_and_finish(&app, &email, password, &secret_key, "2fa-device-3").await;
    assert_eq!(status, StatusCode::OK);
    let LoginFinishResponse::Requires2fa { challenge_id, .. } =
        serde_json::from_slice(&body).unwrap()
    else {
        unreachable!("expected requires_2fa");
    };
    let (status, err): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/login/2fa",
        None,
        Some(&Login2faRequest {
            challenge_id,
            code: recovery,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err.code, "invalid_2fa_code");

    // 7. Status shows 9 remaining recovery codes.
    let (status, s1): (StatusCode, TwoFactorStatusResponse) = request_json(
        &app,
        "GET",
        "/v1/auth/2fa/status",
        Some(&client.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(s1.totp_enabled);
    assert_eq!(s1.recovery_codes_remaining, 9);

    // 8. Disable 2FA using another unused recovery code.
    let (status, _) = request(
        &app,
        "POST",
        "/v1/auth/2fa/totp/disable",
        Some(&client.access_token),
        Some(&TotpDisableRequest {
            code: confirm.recovery_codes[1].clone(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, s2): (StatusCode, TwoFactorStatusResponse) = request_json(
        &app,
        "GET",
        "/v1/auth/2fa/status",
        Some(&client.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!s2.totp_enabled);
    assert_eq!(s2.recovery_codes_remaining, 0);

    sqlx::query("DELETE FROM accounts WHERE id = $1")
        .bind(client.account_id)
        .execute(&pool)
        .await
        .expect("cleanup delete account");
}

#[tokio::test]
#[ignore = "requires live PostgreSQL instance via DATABASE_URL"]
async fn phase1b_master_password_change_revokes_other_sessions_and_preserves_vault() {
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for postgres integration");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .expect("connect to postgres");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("run postgres migrations");

    let app = build_router(Arc::new(AppState::for_test(Some(pool.clone()))));
    let email = format!("pwchg-{}@example.com", Uuid::now_v7().simple());
    let old_password = "old-master-password";
    let new_password = "new-stronger-master-password";
    let secret_key = SecretKey::generate();
    let (session_1, vault_id, vault_key) =
        register_and_login(&app, &email, old_password, &secret_key).await;
    let session_2 = login_client(&app, &email, old_password, &secret_key).await;

    // Create an item encrypted under the vault key before password change.
    let item_id = Uuid::now_v7();
    let item_key = ItemKey::generate();
    let wrapped_item_key = wrap_key(
        vault_key.as_symmetric(),
        item_key.as_symmetric(),
        &WrapAad {
            purpose: "item_key",
            entity_id: item_id,
            key_version: 1,
        },
    )
    .unwrap();
    let (status, _): (StatusCode, EncryptedItemEnvelope) = request_json(
        &app,
        "POST",
        &format!("/v1/vaults/{vault_id}/items"),
        Some(&session_1.access_token),
        Some(&ItemUpsertRequest {
            id: item_id,
            key_version: 1,
            wrapped_item_key_b64: b64(&wrapped_item_key),
            ciphertext_b64: b64(&encrypt_item(
                &login_item(item_id, vault_id, "Before Change", "survives-pw-change"),
                &item_key,
                1,
                1,
            )
            .unwrap()),
            expected_revision: 0,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Wrong current password is rejected with 401 invalid_credentials.
    let (status, prep_bad): (StatusCode, PasswordChangePrepareResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/password/prepare",
        Some(&session_1.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let bad_root = derive(
        &email,
        "wrong-current-password",
        &secret_key,
        &prep_bad.current_account_salt_b64,
        &prep_bad.current_argon2,
    );
    let new_root_bad = derive(
        &email,
        new_password,
        &secret_key,
        &prep_bad.new_account_salt_b64,
        &prep_bad.new_argon2,
    );
    let (bad_login_state, bad_cred_req) =
        client_login_start(&bad_root.opaque_password_key).unwrap();
    let (_new_reg_state, new_reg_req) =
        client_register_start(&new_root_bad.opaque_password_key).unwrap();
    let (status, start_bad): (StatusCode, PasswordChangeStartResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/password/start",
        Some(&session_1.access_token),
        Some(&PasswordChangeStartRequest {
            password_change_id: prep_bad.password_change_id,
            current_credential_request_b64: b64(&bad_cred_req),
            new_registration_request_b64: b64(&new_reg_req),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        bad_login_state
            .finish(
                &bad_root.opaque_password_key,
                &unb64(&start_bad.current_credential_response_b64),
            )
            .is_err()
    );
    // Server must also reject a bogus finalization with 401 invalid_credentials.
    let (status, err): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/password/finish",
        Some(&session_1.access_token),
        Some(&PasswordChangeFinishRequest {
            password_change_id: prep_bad.password_change_id,
            current_credential_finalization_b64: b64(&[0u8; 64]),
            new_registration_upload_b64: b64(&[0u8; 64]),
            wrapped_account_key_b64: b64(&[0u8; 73]),
            wrapped_identity_priv_b64: b64(&[0u8; 105]),
            account_key_version: 2,
            new_kdf_version: None,
            wrapped_account_key_recovery_b64: None,
            recovery_key_verifier_b64: None,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err.code, "invalid_credentials");

    // Valid password change with re-wrapped AccountKey (version 2).
    let (status, prep): (StatusCode, PasswordChangePrepareResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/password/prepare",
        Some(&session_1.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cur_root = derive(
        &email,
        old_password,
        &secret_key,
        &prep.current_account_salt_b64,
        &prep.current_argon2,
    );
    let new_root = derive(
        &email,
        new_password,
        &secret_key,
        &prep.new_account_salt_b64,
        &prep.new_argon2,
    );
    let (cur_login_state, cur_cred_req) =
        client_login_start(&cur_root.opaque_password_key).unwrap();
    let (new_reg_state, new_reg_req) =
        client_register_start(&new_root.opaque_password_key).unwrap();
    let (status, start): (StatusCode, PasswordChangeStartResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/password/start",
        Some(&session_1.access_token),
        Some(&PasswordChangeStartRequest {
            password_change_id: prep.password_change_id,
            current_credential_request_b64: b64(&cur_cred_req),
            new_registration_request_b64: b64(&new_reg_req),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (cur_fin, _) = cur_login_state
        .finish(
            &cur_root.opaque_password_key,
            &unb64(&start.current_credential_response_b64),
        )
        .expect("current opaque finish");
    let new_upload = new_reg_state
        .finish(
            &new_root.opaque_password_key,
            &unb64(&start.new_registration_response_b64),
        )
        .expect("new opaque register finish");
    let rewrapped_ak = wrap_key(
        new_root.master_key.as_symmetric(),
        session_1.account_key.as_symmetric(),
        &WrapAad {
            purpose: "account_key",
            entity_id: session_1.account_id,
            key_version: 2,
        },
    )
    .expect("rewrap account key");
    let rewrapped_identity = wrap_identity_keypair(
        &session_1.account_key,
        &session_1.identity,
        session_1.account_id,
        2,
    )
    .expect("rewrap identity keypair");

    let (status, fin): (StatusCode, PasswordChangeFinishResponse) = request_json(
        &app,
        "POST",
        "/v1/auth/password/finish",
        Some(&session_1.access_token),
        Some(&PasswordChangeFinishRequest {
            password_change_id: prep.password_change_id,
            current_credential_finalization_b64: b64(&cur_fin),
            new_registration_upload_b64: b64(&new_upload),
            wrapped_account_key_b64: b64(&rewrapped_ak),
            wrapped_identity_priv_b64: b64(&rewrapped_identity),
            account_key_version: 2,
            new_kdf_version: None,
            wrapped_account_key_recovery_b64: None,
            recovery_key_verifier_b64: None,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fin.account_key_version, 2);
    assert_eq!(fin.revoked_sessions, 1);

    // Other session is immediately revoked (401).
    let (status, _) = request(
        &app,
        "GET",
        "/v1/sessions",
        Some(&session_2.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Old password login fails.
    let (status, _) =
        opa_login_start_and_finish(&app, &email, old_password, &secret_key, "old-pw-retry").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // New password + same Secret Key logs in and decrypts existing Vault & Item.
    let (status, body) =
        opa_login_start_and_finish(&app, &email, new_password, &secret_key, "new-pw-device").await;
    assert_eq!(status, StatusCode::OK);
    let LoginFinishResponse::Authenticated(login_ok) = serde_json::from_slice(&body).unwrap()
    else {
        unreachable!("expected authenticated");
    };
    assert_eq!(login_ok.account_key_version, 2);
    let recovered_ak = AccountKey::try_from_slice(
        unwrap_key(
            new_root.master_key.as_symmetric(),
            &unb64(&login_ok.wrapped_account_key_b64),
            &WrapAad {
                purpose: "account_key",
                entity_id: login_ok.account_id,
                key_version: 2,
            },
        )
        .expect("unwrap rewrapped account key")
        .as_bytes(),
    )
    .unwrap();
    let recovered_identity = unwrap_identity_keypair(
        &recovered_ak,
        &unb64(&login_ok.wrapped_identity_priv_b64),
        login_ok.account_id,
        2,
    )
    .expect("unwrap rewrapped identity keypair with account_key_version 2");
    assert_eq!(
        recovered_identity.x25519_public_key(),
        session_1.identity.x25519_public_key()
    );
    assert_eq!(
        recovered_identity.ed25519_public_key(),
        session_1.identity.ed25519_public_key()
    );
    let (status, pulled): (StatusCode, SyncPullResponse) = request_json(
        &app,
        "GET",
        "/v1/sync?since=0",
        Some(&login_ok.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let vault_env = pulled.vaults.iter().find(|v| v.id == vault_id).unwrap();
    let _meta = decrypt_vault_envelope(vault_env, &recovered_ak);
    let recovered_vk = VaultKey::try_from_slice(
        unwrap_key(
            recovered_ak.as_symmetric(),
            &unb64(&vault_env.wrapped_vault_key_b64),
            &WrapAad {
                purpose: "vault_key",
                entity_id: vault_id,
                key_version: vault_env.key_version,
            },
        )
        .unwrap()
        .as_bytes(),
    )
    .unwrap();
    let item_env = pulled.items.iter().find(|i| i.id == item_id).unwrap();
    let decrypted = decrypt_item_envelope(item_env, &recovered_vk);
    assert_eq!(decrypted.title, "Before Change");

    sqlx::query("DELETE FROM accounts WHERE id = $1")
        .bind(session_1.account_id)
        .execute(&pool)
        .await
        .expect("cleanup delete account");
}

#[tokio::test]
#[ignore = "requires live PostgreSQL instance via DATABASE_URL"]
async fn phase1b_sessions_list_and_revoke() {
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for postgres integration");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .expect("connect to postgres");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("run postgres migrations");

    let app = build_router(Arc::new(AppState::for_test(Some(pool.clone()))));
    let email = format!("sess-{}@example.com", Uuid::now_v7().simple());
    let password = "session-password-123";
    let secret_key = SecretKey::generate();
    let (s1, _, _) = register_and_login(&app, &email, password, &secret_key).await;
    let s2 = login_client(&app, &email, password, &secret_key).await;
    let s3 = login_client(&app, &email, password, &secret_key).await;

    let (status, list): (StatusCode, SessionsListResponse) = request_json(
        &app,
        "GET",
        "/v1/sessions",
        Some(&s1.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.sessions.len(), 3);
    assert_eq!(list.sessions.iter().filter(|s| s.is_current).count(), 1);

    let other_id = list.sessions.iter().find(|s| !s.is_current).unwrap().id;
    let (status, _) = request(
        &app,
        "DELETE",
        &format!("/v1/sessions/{other_id}"),
        Some(&s1.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Revoking remaining other sessions revokes exactly 1 (leaving s1).
    let (status, revoked): (StatusCode, RevokeSessionsResponse) = request_json(
        &app,
        "DELETE",
        "/v1/sessions",
        Some(&s1.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(revoked.revoked_sessions, 1);

    let (status, _) = request(
        &app,
        "GET",
        "/v1/sessions",
        Some(&s2.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = request(
        &app,
        "GET",
        "/v1/sessions",
        Some(&s3.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    sqlx::query("DELETE FROM accounts WHERE id = $1")
        .bind(s1.account_id)
        .execute(&pool)
        .await
        .expect("cleanup delete account");
}

#[tokio::test]
#[ignore = "requires live PostgreSQL instance via DATABASE_URL"]
async fn phase1b_trash_restore_permanent_delete_and_revisions() {
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for postgres integration");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .expect("connect to postgres");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("run postgres migrations");

    let app = build_router(Arc::new(AppState::for_test(Some(pool.clone()))));
    let email = format!("trash-{}@example.com", Uuid::now_v7().simple());
    let password = "trash-password-123";
    let secret_key = SecretKey::generate();
    let (client, vault_id, vault_key) =
        register_and_login(&app, &email, password, &secret_key).await;

    let item_id = Uuid::now_v7();
    let item_key = ItemKey::generate();
    let wrapped_item_key = wrap_key(
        vault_key.as_symmetric(),
        item_key.as_symmetric(),
        &WrapAad {
            purpose: "item_key",
            entity_id: item_id,
            key_version: 1,
        },
    )
    .unwrap();

    // Create rev 1.
    let (status, _): (StatusCode, EncryptedItemEnvelope) = request_json(
        &app,
        "POST",
        &format!("/v1/vaults/{vault_id}/items"),
        Some(&client.access_token),
        Some(&ItemUpsertRequest {
            id: item_id,
            key_version: 1,
            wrapped_item_key_b64: b64(&wrapped_item_key),
            ciphertext_b64: b64(&encrypt_item(
                &login_item(item_id, vault_id, "v1 title", "pw-1"),
                &item_key,
                1,
                1,
            )
            .unwrap()),
            expected_revision: 0,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Update to rev 2 and rev 3.
    for (expected, title, pw) in [(1, "v2 title", "pw-2"), (2, "v3 title", "pw-3")] {
        let (status, _): (StatusCode, EncryptedItemEnvelope) = request_json(
            &app,
            "PUT",
            &format!("/v1/vaults/{vault_id}/items/{item_id}"),
            Some(&client.access_token),
            Some(&ItemUpsertRequest {
                id: item_id,
                key_version: 1,
                wrapped_item_key_b64: b64(&wrapped_item_key),
                ciphertext_b64: b64(&encrypt_item(
                    &login_item(item_id, vault_id, title, pw),
                    &item_key,
                    1,
                    expected + 1,
                )
                .unwrap()),
                expected_revision: expected,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    // Revisions returns rev 2 then rev 1, both decryptable with their ItemAad(revision).
    let (status, revs): (StatusCode, ItemRevisionsResponse) = request_json(
        &app,
        "GET",
        &format!("/v1/vaults/{vault_id}/items/{item_id}/revisions"),
        Some(&client.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(revs.revisions.len(), 2);
    assert_eq!(revs.revisions[0].revision, 2);
    assert_eq!(revs.revisions[1].revision, 1);
    for (rev_env, expected_title) in revs.revisions.iter().zip(["v2 title", "v1 title"]) {
        let dec = decrypt_item(
            &unb64(&rev_env.ciphertext_b64),
            &item_key,
            ItemAad {
                vault_id,
                item_id,
                key_version: rev_env.key_version,
                revision: rev_env.revision,
            },
        )
        .expect("decrypt archived revision");
        assert_eq!(dec.title, expected_title);
    }

    // Soft-delete -> appears in /v1/trash.
    let (status, deleted_env): (StatusCode, EncryptedItemEnvelope) = request_json(
        &app,
        "DELETE",
        &format!("/v1/vaults/{vault_id}/items/{item_id}"),
        Some(&client.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(deleted_env.deleted_at.is_some());

    let (status, trash): (StatusCode, TrashListResponse) = request_json(
        &app,
        "GET",
        "/v1/trash",
        Some(&client.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(trash.items.iter().any(|i| i.id == item_id));

    // Restore -> deleted_at cleared, revision unchanged, sync_seq increased, decryptable.
    let (status, restored): (StatusCode, EncryptedItemEnvelope) = request_json(
        &app,
        "POST",
        &format!("/v1/vaults/{vault_id}/items/{item_id}/restore"),
        Some(&client.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(restored.deleted_at.is_none());
    assert_eq!(restored.revision, deleted_env.revision);
    assert!(restored.sync_seq > deleted_env.sync_seq);
    assert_eq!(
        decrypt_item_envelope(&restored, &vault_key).title,
        "v3 title"
    );

    // Restoring a live item fails with 400 invalid_request.
    let (status, err): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "POST",
        &format!("/v1/vaults/{vault_id}/items/{item_id}/restore"),
        Some(&client.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err.code, "invalid_request");

    // Permanent delete removes row and cascades item_revisions.
    let (status, _) = request(
        &app,
        "DELETE",
        &format!("/v1/vaults/{vault_id}/items/{item_id}?permanent=true"),
        Some(&client.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _) = request(
        &app,
        "GET",
        &format!("/v1/vaults/{vault_id}/items/{item_id}/revisions"),
        Some(&client.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    sqlx::query("DELETE FROM accounts WHERE id = $1")
        .bind(client.account_id)
        .execute(&pool)
        .await
        .expect("cleanup delete account");
}

// ---------------------------------------------------------------------------
// Phase 3 end-to-end integration tests
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires live PostgreSQL instance via DATABASE_URL"]
async fn phase3_shared_vault_x25519_roles_and_key_rotation() {
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for postgres integration");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .expect("connect to postgres");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("run postgres migrations");

    let app = build_router(Arc::new(AppState::for_test(Some(pool.clone()))));
    let suffix = Uuid::now_v7().simple().to_string();
    let alice_email = format!("p3-alice-{suffix}@example.com");
    let bob_email = format!("p3-bob-{suffix}@example.com");
    let (alice, vault_id, vault_key_v1) = register_and_login(
        &app,
        &alice_email,
        "alice-password-p3",
        &SecretKey::generate(),
    )
    .await;
    let (bob, _bob_vault, _bob_vault_key) =
        register_and_login(&app, &bob_email, "bob-password-p3", &SecretKey::generate()).await;

    // 1. Alice creates an item in her vault.
    let item_id = Uuid::now_v7();
    let item_key = ItemKey::generate();
    let wrapped_item_key = wrap_key(
        vault_key_v1.as_symmetric(),
        item_key.as_symmetric(),
        &WrapAad {
            purpose: "item_key",
            entity_id: item_id,
            key_version: 1,
        },
    )
    .expect("wrap item key");
    let (status, _item_env): (StatusCode, EncryptedItemEnvelope) = request_json(
        &app,
        "POST",
        &format!("/v1/vaults/{vault_id}/items"),
        Some(&alice.access_token),
        Some(&ItemUpsertRequest {
            id: item_id,
            key_version: 1,
            wrapped_item_key_b64: b64(&wrapped_item_key),
            ciphertext_b64: b64(&encrypt_item(
                &login_item(item_id, vault_id, "Shared Login", "shared-pw-v1"),
                &item_key,
                1,
                1,
            )
            .expect("encrypt item")),
            expected_revision: 0,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 2. Alice looks up Bob's public keys and shares the vault as viewer.
    let (status, bob_pub): (StatusCode, AccountPublicKeyResponse) = request_json(
        &app,
        "GET",
        &format!("/v1/accounts/public-key?email={bob_email}"),
        Some(&alice.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bob_pub.account_id, bob.account_id);
    let bob_x25519_pub: [u8; 32] = unb64(&bob_pub.identity_x25519_pub_b64)
        .try_into()
        .expect("32B x25519 pubkey");

    let shared_wrap =
        seal_vault_key_for_recipient(&alice.identity, &bob_x25519_pub, &vault_key_v1, vault_id, 1)
            .expect("seal vault key for bob");

    let (status, added): (StatusCode, VaultMemberInfo) = request_json(
        &app,
        "POST",
        &format!("/v1/vaults/{vault_id}/members"),
        Some(&alice.access_token),
        Some(&AddVaultMemberRequest {
            account_id: bob.account_id,
            role: "viewer".to_owned(),
            key_version: 1,
            wrapped_vault_key_b64: b64(&shared_wrap),
            wrap_kind: "x25519_share".to_owned(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(added.role, "viewer");
    assert_eq!(added.wrap_kind, "x25519_share");

    // 3. Bob pulls via /v1/sync, verifies wrap_kind + sender Ed25519 pub, unwraps & decrypts.
    let (status, bob_sync): (StatusCode, SyncPullResponse) = request_json(
        &app,
        "GET",
        "/v1/sync?since=0",
        Some(&bob.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let shared_vault_env = bob_sync
        .vaults
        .iter()
        .find(|v| v.id == vault_id)
        .expect("shared vault visible in bob sync");
    assert_eq!(shared_vault_env.wrap_kind, "x25519_share");
    let sender_ed_pub: [u8; 32] = unb64(
        shared_vault_env
            .granted_by_ed25519_pub_b64
            .as_deref()
            .expect("granted_by_ed25519_pub_b64 present"),
    )
    .try_into()
    .expect("32B ed25519 pubkey");
    assert_eq!(sender_ed_pub, alice.identity.ed25519_public_key());

    let bob_vault_key = open_shared_vault_key(
        &bob.identity,
        &sender_ed_pub,
        &unb64(&shared_vault_env.wrapped_vault_key_b64),
        vault_id,
        shared_vault_env.key_version,
    )
    .expect("bob opens shared vault key");
    assert_eq!(bob_vault_key.as_bytes(), vault_key_v1.as_bytes());
    let decrypted_meta = decrypt_vault_metadata(
        &unb64(&shared_vault_env.ciphertext_b64),
        &bob_vault_key,
        VaultAad {
            vault_id,
            key_version: shared_vault_env.key_version,
            revision: shared_vault_env.revision,
        },
    )
    .expect("bob decrypts vault metadata");
    assert_eq!(decrypted_meta.name, "SSE vault");

    let shared_item_env = bob_sync
        .items
        .iter()
        .find(|i| i.id == item_id)
        .expect("shared item visible to bob");
    assert_eq!(
        decrypt_item_envelope(shared_item_env, &bob_vault_key).title,
        "Shared Login"
    );

    // 4. Bob (viewer) write attempt is rejected 403 forbidden.
    let (status, err): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "PUT",
        &format!("/v1/vaults/{vault_id}/items/{item_id}"),
        Some(&bob.access_token),
        Some(&ItemUpsertRequest {
            id: item_id,
            key_version: 1,
            wrapped_item_key_b64: b64(&wrapped_item_key),
            ciphertext_b64: b64(&encrypt_item(
                &login_item(item_id, vault_id, "Bob Edit", "shared-pw-v2"),
                &item_key,
                1,
                2,
            )
            .expect("encrypt bob item")),
            expected_revision: 1,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err.code, "forbidden");

    // 5. Alice promotes Bob to editor; Bob edits successfully.
    let (status, promoted): (StatusCode, VaultMemberInfo) = request_json(
        &app,
        "PATCH",
        &format!("/v1/vaults/{vault_id}/members/{}", bob.account_id),
        Some(&alice.access_token),
        Some(&UpdateVaultMemberRoleRequest {
            role: "editor".to_owned(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(promoted.role, "editor");

    let (status, edited): (StatusCode, EncryptedItemEnvelope) = request_json(
        &app,
        "PUT",
        &format!("/v1/vaults/{vault_id}/items/{item_id}"),
        Some(&bob.access_token),
        Some(&ItemUpsertRequest {
            id: item_id,
            key_version: 1,
            wrapped_item_key_b64: b64(&wrapped_item_key),
            ciphertext_b64: b64(&encrypt_item(
                &login_item(item_id, vault_id, "Bob Edit", "shared-pw-v2"),
                &item_key,
                1,
                2,
            )
            .expect("encrypt bob item")),
            expected_revision: 1,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(edited.revision, 2);

    // Last owner cannot be demoted or removed.
    let (status, err): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "PATCH",
        &format!("/v1/vaults/{vault_id}/members/{}", alice.account_id),
        Some(&alice.access_token),
        Some(&UpdateVaultMemberRoleRequest {
            role: "editor".to_owned(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err.code, "invalid_request");

    // 6. Alice removes Bob & rotates vault key (key_version = 2).
    let (status, _) = request(
        &app,
        "DELETE",
        &format!("/v1/vaults/{vault_id}/members/{}", bob.account_id),
        Some(&alice.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, members): (StatusCode, VaultMembersResponse) = request_json(
        &app,
        "GET",
        &format!("/v1/vaults/{vault_id}/members"),
        Some(&alice.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(members.members.len(), 1);
    assert_eq!(members.members[0].account_id, alice.account_id);

    let vault_key_v2 = VaultKey::generate();
    let wrapped_v2_alice = wrap_key(
        alice.account_key.as_symmetric(),
        vault_key_v2.as_symmetric(),
        &WrapAad {
            purpose: "vault_key",
            entity_id: vault_id,
            key_version: 2,
        },
    )
    .expect("wrap vault key v2");
    let rotated_ct = encrypt_vault_metadata(
        &vault_metadata(vault_id, "Rotated Vault v2"),
        &vault_key_v2,
        2,
        2,
    )
    .expect("encrypt rotated vault");

    let (status, rotated): (StatusCode, EncryptedVaultEnvelope) = request_json(
        &app,
        "POST",
        &format!("/v1/vaults/{vault_id}/rotate-key"),
        Some(&alice.access_token),
        Some(&RotateVaultKeyRequest {
            new_key_version: 2,
            expected_revision: 1,
            ciphertext_b64: b64(&rotated_ct),
            member_wraps: vec![RotateVaultKeyMemberWrap {
                account_id: alice.account_id,
                wrapped_vault_key_b64: b64(&wrapped_v2_alice),
                wrap_kind: "account_key".to_owned(),
            }],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rotated.key_version, 2);
    assert_eq!(rotated.revision, 2);

    // Bob now gets 404 on the vault members endpoint and cannot decrypt v2 ciphertext with v1 key.
    let (status, _): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "GET",
        &format!("/v1/vaults/{vault_id}/members"),
        Some(&bob.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        decrypt_vault_metadata(
            &unb64(&rotated.ciphertext_b64),
            &vault_key_v1,
            VaultAad {
                vault_id,
                key_version: 2,
                revision: 2,
            },
        )
        .is_err()
    );
    assert!(
        decrypt_vault_metadata(
            &unb64(&rotated.ciphertext_b64),
            &vault_key_v1,
            VaultAad {
                vault_id,
                key_version: 1,
                revision: 1,
            },
        )
        .is_err()
    );
    let meta_v2 = decrypt_vault_metadata(
        &unb64(&rotated.ciphertext_b64),
        &vault_key_v2,
        VaultAad {
            vault_id,
            key_version: 2,
            revision: 2,
        },
    )
    .unwrap();
    assert_eq!(meta_v2.name, "Rotated Vault v2");

    for account_id in [alice.account_id, bob.account_id] {
        sqlx::query("DELETE FROM accounts WHERE id = $1")
            .bind(account_id)
            .execute(&pool)
            .await
            .expect("cleanup delete account");
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL instance via DATABASE_URL"]
async fn phase3_encrypted_attachments_crud_and_isolation() {
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for postgres integration");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .expect("connect to postgres");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("run postgres migrations");

    let app = build_router(Arc::new(AppState::for_test(Some(pool.clone()))));
    let suffix = Uuid::now_v7().simple().to_string();
    let alice_email = format!("att-alice-{suffix}@example.com");
    let bob_email = format!("att-bob-{suffix}@example.com");
    let carol_email = format!("att-carol-{suffix}@example.com");
    let (alice, vault_id, vault_key) =
        register_and_login(&app, &alice_email, "att-alice-pw", &SecretKey::generate()).await;
    let (bob, _, _) =
        register_and_login(&app, &bob_email, "att-bob-pw", &SecretKey::generate()).await;
    let (carol, _, _) =
        register_and_login(&app, &carol_email, "att-carol-pw", &SecretKey::generate()).await;

    // Create item owned by Alice.
    let item_id = Uuid::now_v7();
    let item_key = ItemKey::generate();
    let wrapped_item_key = wrap_key(
        vault_key.as_symmetric(),
        item_key.as_symmetric(),
        &WrapAad {
            purpose: "item_key",
            entity_id: item_id,
            key_version: 1,
        },
    )
    .expect("wrap item key");
    let (status, _): (StatusCode, EncryptedItemEnvelope) = request_json(
        &app,
        "POST",
        &format!("/v1/vaults/{vault_id}/items"),
        Some(&alice.access_token),
        Some(&ItemUpsertRequest {
            id: item_id,
            key_version: 1,
            wrapped_item_key_b64: b64(&wrapped_item_key),
            ciphertext_b64: b64(&encrypt_item(
                &login_item(item_id, vault_id, "Item With Attachment", "att-pw"),
                &item_key,
                1,
                1,
            )
            .expect("encrypt item")),
            expected_revision: 0,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Share vault with Bob as viewer.
    let shared_wrap = seal_vault_key_for_recipient(
        &alice.identity,
        &bob.identity.x25519_public_key(),
        &vault_key,
        vault_id,
        1,
    )
    .expect("seal vault key for bob");
    let (status, _): (StatusCode, VaultMemberInfo) = request_json(
        &app,
        "POST",
        &format!("/v1/vaults/{vault_id}/members"),
        Some(&alice.access_token),
        Some(&AddVaultMemberRequest {
            account_id: bob.account_id,
            role: "viewer".to_owned(),
            key_version: 1,
            wrapped_vault_key_b64: b64(&shared_wrap),
            wrap_kind: "x25519_share".to_owned(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Upload encrypted attachment as Alice.
    let attachment_id = Uuid::now_v7();
    let plaintext = b"passwowld-top-secret-recovery-document-v1".to_vec();
    let aad = AttachmentAad {
        vault_id,
        item_id,
        attachment_id,
        key_version: 1,
    };
    let ciphertext = encrypt_attachment(&item_key, &aad, &plaintext).expect("encrypt attachment");
    let digest = sha256_digest(&ciphertext);
    let base_uri = format!("/v1/vaults/{vault_id}/items/{item_id}/attachments");
    let item_att_uri = format!("{base_uri}/{attachment_id}");

    let (status, meta): (StatusCode, AttachmentMetadataResponse) = request_json(
        &app,
        "POST",
        &base_uri,
        Some(&alice.access_token),
        Some(&AttachmentUploadRequest {
            id: attachment_id,
            key_version: 1,
            ciphertext_b64: b64(&ciphertext),
            size_bytes: plaintext.len() as u64,
            sha256_b64: b64(&digest),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(meta.id, attachment_id);
    assert_eq!(meta.size_bytes, plaintext.len() as u64);
    assert_eq!(unb64(&meta.sha256_b64), digest);

    // List metadata as viewer (Bob) succeeds.
    let (status, list): (StatusCode, AttachmentListResponse) =
        request_json(&app, "GET", &base_uri, Some(&bob.access_token), None::<&()>).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.attachments.len(), 1);
    assert_eq!(list.attachments[0].id, attachment_id);

    // Download & decrypt + verify SHA-256 as Bob (viewer).
    let (status, downloaded): (StatusCode, AttachmentDownloadResponse) = request_json(
        &app,
        "GET",
        &item_att_uri,
        Some(&bob.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dl_ct = unb64(&downloaded.ciphertext_b64);
    assert_eq!(sha256_digest(&dl_ct), digest);
    let dl_pt = decrypt_attachment(&item_key, &aad, &dl_ct).expect("decrypt attachment");
    assert_eq!(dl_pt.as_slice(), plaintext.as_slice());

    // Non-member (Carol) gets 404 on list and download.
    let (status, _): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "GET",
        &base_uri,
        Some(&carol.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "GET",
        &item_att_uri,
        Some(&carol.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Viewer (Bob) cannot upload or delete -> 403 forbidden.
    let (status, err): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "POST",
        &base_uri,
        Some(&bob.access_token),
        Some(&AttachmentUploadRequest {
            id: Uuid::now_v7(),
            key_version: 1,
            ciphertext_b64: b64(&ciphertext),
            size_bytes: plaintext.len() as u64,
            sha256_b64: b64(&digest),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err.code, "forbidden");

    let (status, err): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "DELETE",
        &item_att_uri,
        Some(&bob.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err.code, "forbidden");

    // Promote Bob to editor, then Bob deletes -> 204, re-fetch -> 404.
    let (status, _): (StatusCode, VaultMemberInfo) = request_json(
        &app,
        "PATCH",
        &format!("/v1/vaults/{vault_id}/members/{}", bob.account_id),
        Some(&alice.access_token),
        Some(&UpdateVaultMemberRoleRequest {
            role: "editor".to_owned(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = request(
        &app,
        "DELETE",
        &item_att_uri,
        Some(&bob.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _): (StatusCode, ApiErrorResponse) = request_json(
        &app,
        "GET",
        &item_att_uri,
        Some(&alice.access_token),
        None::<&()>,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    for account_id in [alice.account_id, bob.account_id, carol.account_id] {
        sqlx::query("DELETE FROM accounts WHERE id = $1")
            .bind(account_id)
            .execute(&pool)
            .await
            .expect("cleanup delete account");
    }
}
