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

    let state = Arc::new(AppState {
        db: Some(pool),
        registration_enabled: cfg.registration_enabled,
    });
    let app = build_router(state);

    let listener = TcpListener::bind(cfg.bind_addr).await?;
    tracing::info!("passwowld-server listening on {}", cfg.bind_addr);

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutdown signal received");
}
