#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use passwowld_server::{AppState, build_router};
use sqlx::{Row, postgres::PgPoolOptions};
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
    let app = build_router(Arc::new(AppState {
        db: Some(pool.clone()),
        registration_enabled: true,
    }));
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
