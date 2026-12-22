//! Passwowld self-hosted server (Axum + SQLx, PostgreSQL 17+ only).
//!
//! Zero-knowledge boundary: the server stores OPAQUE password files and
//! AEAD ciphertexts only; it never sees master passwords, Secret Keys,
//! vault names, or item contents. See `SPEC/SYNC_PROTOCOL.md` and
//! `SPEC/CRYPTO_SPEC.md`.

pub mod config;

mod account;
mod auth;
mod error;
mod jwt;
mod rate_limit;
mod resources;
mod sharing;
mod state;
mod totp;

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware,
    response::IntoResponse,
    routing::{delete, get, patch, post, put},
};
use passwowld_core_sync::{PROTOCOL_VERSION_V1, ServerStatusResponse};
use serde::Serialize;
use tower_http::{cors::CorsLayer, trace::TraceLayer};

pub use crate::error::ApiError;
pub use crate::state::AppState;

/// Request-body cap for standard JSON endpoints. The largest legitimate body
/// is a 1 MiB ciphertext in base64 (~1.4 MiB) plus envelope fields; 4 MiB
/// leaves headroom while bounding memory per request.
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Computes the HTTP body limit for base64-encoded encrypted attachment uploads.
fn attachment_upload_body_limit(attachment_max_bytes: usize) -> usize {
    attachment_max_bytes
        .saturating_add(1024)
        .saturating_mul(4)
        .saturating_div(3)
        .saturating_add(64 * 1024)
        .max(MAX_BODY_BYTES)
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    database: &'static str,
}

fn build_cors_layer(allowed_origins: &[String]) -> CorsLayer {
    if allowed_origins.is_empty() {
        tracing::warn!(
            "CORS_ALLOWED_ORIGINS is not set; using permissive CORS. \
             Set CORS_ALLOWED_ORIGINS in production."
        );
        return CorsLayer::permissive();
    }
    let origins: Vec<HeaderValue> = allowed_origins
        .iter()
        .filter_map(|origin| HeaderValue::from_str(origin).ok())
        .collect();
    if origins.is_empty() {
        tracing::warn!("no valid origins in CORS_ALLOWED_ORIGINS; using permissive CORS");
        return CorsLayer::permissive();
    }
    CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE, header::ACCEPT])
}

/// Builds the full HTTP router around shared state.
pub fn build_router(state: Arc<AppState>) -> Router {
    let cors = build_cors_layer(&state.cors_allowed_origins);

    let auth_routes = Router::new()
        .route("/v1/auth/register/prepare", post(auth::register_prepare))
        .route("/v1/auth/register/start", post(auth::register_start))
        .route("/v1/auth/register/finish", post(auth::register_finish))
        .route("/v1/auth/login/prepare", post(auth::login_prepare))
        .route("/v1/auth/login/start", post(auth::login_start))
        .route("/v1/auth/login/finish", post(auth::login_finish))
        .route("/v1/auth/login/2fa", post(auth::login_2fa))
        .route("/v1/auth/refresh", post(auth::refresh))
        .route("/v1/auth/logout", post(auth::logout))
        .route("/v1/auth/2fa/status", get(account::two_factor_status))
        .route("/v1/auth/2fa/totp/setup", post(account::totp_setup))
        .route("/v1/auth/2fa/totp/confirm", post(account::totp_confirm))
        .route("/v1/auth/2fa/totp/disable", post(account::totp_disable))
        .route("/v1/auth/password/prepare", post(account::password_prepare))
        .route("/v1/auth/password/start", post(account::password_start))
        .route("/v1/auth/password/finish", post(account::password_finish))
        .route(
            "/v1/auth/recovery-key/status",
            get(account::recovery_key_status),
        )
        .route("/v1/auth/recovery-key", put(account::set_recovery_key))
        .route("/v1/auth/recover/prepare", post(auth::recover_prepare))
        .route("/v1/auth/recover/start", post(auth::recover_start))
        .route("/v1/auth/recover/finish", post(auth::recover_finish))
        .route("/v1/auth/pair/create", post(auth::pair_create))
        .route("/v1/auth/pair/claim", post(auth::pair_claim))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::ip_rate_limit,
        ));

    let attachment_limit = attachment_upload_body_limit(state.attachment_max_bytes);

    let standard_routes = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/status", get(v1_status))
        .merge(auth_routes)
        .route(
            "/v1/accounts/public-key",
            get(sharing::get_account_public_key),
        )
        .route(
            "/v1/sessions",
            get(account::list_sessions).delete(account::revoke_other_sessions),
        )
        .route("/v1/sessions/{session_id}", delete(account::revoke_session))
        .route("/v1/vaults", post(resources::create_vault))
        .route(
            "/v1/vaults/{vault_id}",
            put(resources::update_vault).delete(resources::delete_vault),
        )
        .route(
            "/v1/vaults/{vault_id}/members",
            get(sharing::list_vault_members).post(sharing::add_vault_member),
        )
        .route(
            "/v1/vaults/{vault_id}/members/{account_id}",
            patch(sharing::update_vault_member_role).delete(sharing::remove_vault_member),
        )
        .route(
            "/v1/vaults/{vault_id}/rotate-key",
            post(sharing::rotate_vault_key),
        )
        .route("/v1/vaults/{vault_id}/items", post(resources::create_item))
        .route(
            "/v1/vaults/{vault_id}/items/{item_id}",
            put(resources::update_item).delete(resources::delete_item),
        )
        .route(
            "/v1/vaults/{vault_id}/items/{item_id}/restore",
            post(resources::restore_item),
        )
        .route(
            "/v1/vaults/{vault_id}/items/{item_id}/revisions",
            get(resources::list_item_revisions),
        )
        .route(
            "/v1/vaults/{vault_id}/items/{item_id}/attachments",
            get(sharing::list_attachments),
        )
        .route(
            "/v1/vaults/{vault_id}/items/{item_id}/attachments/{attachment_id}",
            get(sharing::download_attachment).delete(sharing::delete_attachment),
        )
        .route("/v1/trash", get(resources::list_trash))
        .route("/v1/sync", get(resources::sync))
        .route("/v1/events", get(resources::events))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES));

    let attachment_upload_route = Router::new()
        .route(
            "/v1/vaults/{vault_id}/items/{item_id}/attachments",
            post(sharing::upload_attachment),
        )
        .layer(DefaultBodyLimit::max(attachment_limit));

    standard_routes
        .merge(attachment_upload_route)
        .fallback(not_found)
        .layer(TraceLayer::new_for_http())
        .layer(cors)
        .with_state(state)
}

async fn not_found() -> ApiError {
    ApiError::not_found()
}

async fn healthz(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let Some(pool) = &state.db else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(HealthResponse {
                status: "degraded",
                database: "not_configured",
            }),
        );
    };

    match sqlx::query("SELECT 1").execute(pool).await {
        Ok(_) => (
            StatusCode::OK,
            Json(HealthResponse {
                status: "ok",
                database: "connected",
            }),
        ),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(HealthResponse {
                status: "degraded",
                database: "unreachable",
            }),
        ),
    }
}

async fn v1_status(State(state): State<Arc<AppState>>) -> Json<ServerStatusResponse> {
    Json(ServerStatusResponse {
        service: "passwowld-server".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_version: PROTOCOL_VERSION_V1,
        database_backend: "postgresql".to_owned(),
        registration_enabled: state.registration_enabled,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn status_endpoint_reports_postgresql_and_v1() {
        let app = build_router(Arc::new(AppState::for_test(None)));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 64)
            .await
            .unwrap();
        let status: ServerStatusResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(status.protocol_version, PROTOCOL_VERSION_V1);
        assert_eq!(status.database_backend, "postgresql");
        assert!(status.registration_enabled);
    }

    #[tokio::test]
    async fn unknown_route_and_missing_db_use_unified_errors() {
        let app = build_router(Arc::new(AppState::for_test(None)));

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/nope")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 64)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["code"], "not_found");

        // DB-backed endpoint without a database: 503 database_unavailable.
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/auth/login/prepare")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"email":"alice@example.com"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 64)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["code"], "database_unavailable");
    }

    #[tokio::test]
    async fn registration_disabled_gate_returns_403() {
        let mut state = AppState::for_test(None);
        state.registration_enabled = false;
        let app = build_router(Arc::new(state));

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/auth/register/prepare")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"email":"alice@example.com"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 64)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["code"], "registration_disabled");
    }

    #[tokio::test]
    async fn cors_allowed_origins_restricts_allow_origin_header() {
        let mut state = AppState::for_test(None);
        state.cors_allowed_origins = vec!["https://vault.example.com".to_owned()];
        let app = build_router(Arc::new(state));

        let allowed = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/status")
                    .header("origin", "https://vault.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            allowed
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("https://vault.example.com")
        );

        let disallowed = app
            .oneshot(
                Request::builder()
                    .uri("/v1/status")
                    .header("origin", "https://evil.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            disallowed
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );
    }

    #[test]
    fn attachment_upload_body_limit_covers_base64_10mib() {
        let limit = attachment_upload_body_limit(10 * 1024 * 1024);
        let expected_min = (10 * 1024 * 1024 + 1024) * 4 / 3 + 1024;
        assert!(limit >= expected_min);
        assert!(attachment_upload_body_limit(1024) >= MAX_BODY_BYTES);
    }

    #[tokio::test]
    async fn auth_route_keeps_default_body_limit_while_attachment_route_is_raised() {
        let app = build_router(Arc::new(AppState::for_test(None)));
        // Valid JSON whose size (5 MiB) exceeds MAX_BODY_BYTES (4 MiB) but is
        // below the attachment upload limit.
        let mut oversized_json = String::with_capacity(5 * 1024 * 1024 + 64);
        oversized_json.push_str(r#"{"email":"alice@example.com","pad":""#);
        oversized_json.extend(std::iter::repeat_n('a', 5 * 1024 * 1024));
        oversized_json.push_str(r#""}"#);

        // If the 4 MiB cap were bypassed, login_prepare would reach require_db()
        // and return 503 database_unavailable; hitting the limit yields 400.
        let auth_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/auth/login/prepare")
                    .header("content-type", "application/json")
                    .body(Body::from(oversized_json.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_resp.status(), StatusCode::BAD_REQUEST);

        // Attachment upload route is merged with its own raised limit and still
        // enforces Bearer auth.
        let att_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/vaults/00000000-0000-0000-0000-000000000001/items/00000000-0000-0000-0000-000000000002/attachments")
                    .header("content-type", "application/json")
                    .body(Body::from(oversized_json))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(att_resp.status(), StatusCode::UNAUTHORIZED);
    }
}
