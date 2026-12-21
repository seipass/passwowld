use std::net::SocketAddr;
use std::sync::Arc;

use passwowld_server::{AppState, build_router, config::ServerConfig};
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tracing_subscriber::{EnvFilter, fmt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();

    fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("passwowld_server=info,tower_http=info")),
        )
        .init();

    let cfg = ServerConfig::from_env()?;
    tracing::info!("connecting to PostgreSQL...");

    let pool = PgPoolOptions::new()
        .max_connections(16)
        .connect(&cfg.database_url)
        .await?;

    tracing::info!("running PostgreSQL migrations...");
    sqlx::migrate!("./migrations").run(&pool).await?;

    let mut state = AppState::with_kms_key(
        Some(pool),
        cfg.registration_enabled,
        cfg.jwt_secret,
        cfg.opaque_server_setup,
        cfg.server_kms_key,
    );
    state.argon2_params = cfg.argon2_params;
    state.auth_rate_limit_per_minute = cfg.auth_rate_limit_per_minute;
    state.cors_allowed_origins = cfg.cors_allowed_origins;
    state.attachment_max_bytes = cfg.attachment_max_bytes;
    let app = build_router(Arc::new(state));

    let listener = TcpListener::bind(cfg.bind_addr).await?;
    tracing::info!("passwowld-server listening on {}", cfg.bind_addr);

    // ConnectInfo supplies the client IP for auth rate limiting.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutdown signal received");
}
