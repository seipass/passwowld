//! Passwowld self-hosted server (Axum + SQLx, PostgreSQL 17+ only).
//!
//! Zero-knowledge boundary: the server stores OPAQUE password files and
//! AEAD ciphertexts only; it never sees master passwords, Secret Keys,
//! vault names, or item contents. See `SPEC/SYNC_PROTOCOL.md` and
//! `SPEC/CRYPTO_SPEC.md`.

pub mod config;

mod auth;
mod error;
mod jwt;
mod rate_limit;
mod resources;
mod state;

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    middleware,
    response::IntoResponse,
    routing::{get, post, put},
};
use passwowld_core_sync::{PROTOCOL_VERSION_V1, ServerStatusResponse};
use serde::Serialize;
use tower_http::{cors::CorsLayer, trace::TraceLayer};

pub use crate::error::ApiError;
pub use crate::state::AppState;

/// Request-body cap. The largest legitimate body is a 1 MiB ciphertext in
/// base64 (~1.4 MiB) plus envelope fields; 4 MiB leaves headroom while
/// bounding memory per request.
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    database: &'static str,
}

/// Builds the full HTTP router around shared state.
pub fn build_router(state: Arc<AppState>) -> Router {
    let auth_routes = Router::new()
        .route("/v1/auth/register/prepare", post(auth::register_prepare))
        .route("/v1/auth/register/start", post(auth::register_start))
        .route("/v1/auth/register/finish", post(auth::register_finish))
        .route("/v1/auth/login/prepare", post(auth::login_prepare))
        .route("/v1/auth/login/start", post(auth::login_start))
        .route("/v1/auth/login/finish", post(auth::login_finish))
        .route("/v1/auth/refresh", post(auth::refresh))
        .route("/v1/auth/logout", post(auth::logout))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::ip_rate_limit,
        ));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/status", get(v1_status))
        .merge(auth_routes)
        .route("/v1/vaults", post(resources::create_vault))
        .route(
            "/v1/vaults/{vault_id}",
            put(resources::update_vault).delete(resources::delete_vault),
        )
        .route("/v1/vaults/{vault_id}/items", post(resources::create_item))
        .route(
            "/v1/vaults/{vault_id}/items/{item_id}",
            put(resources::update_item).delete(resources::delete_item),
        )
        .route("/v1/sync", get(resources::sync))
        .route("/v1/events", get(resources::events))
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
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
}
