//! Starts the Axum coordinator and binds its WebSocket endpoint.

use anyhow::{Context, Result};
use coordinator::database::PostgresDatabase;
use std::net::SocketAddr;
use std::sync::Arc;

/// Load optional environment defaults before Tokio starts worker threads.
fn main() -> Result<()> {
    dotenvy::dotenv().ok();
    run()
}

/// Serve both WebSocket routes on the supplied address, defaulting to loopback.
#[tokio::main]
async fn run() -> Result<()> {
    let filter = tracing_subscriber::EnvFilter::builder()
        .with_default_directive(tracing::Level::INFO.into())
        .from_env_lossy();
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
    let address: SocketAddr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:8080".into())
        .parse()?;
    let url = std::env::var("COORDINATOR_DATABASE_URL")
        .context("COORDINATOR_DATABASE_URL is required")?;
    let database = Arc::new(
        PostgresDatabase::connect(&url)
            .await
            .context("initializing coordinator database")?,
    );
    let coordinator = coordinator::Coordinator::start(database.clone()).await?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    tracing::info!("Coordinator listening on {}", listener.local_addr()?);
    let result = coordinator.serve(listener, shutdown_signal()).await;
    database.close().await;
    result?;
    Ok(())
}

/// Handle interactive shutdown and service termination on Unix.
async fn shutdown_signal() {
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        signal(SignalKind::terminate())
            .expect("register SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        result = tokio::signal::ctrl_c() => result.expect("register Ctrl+C handler"),
        _ = terminate => {}
    }
}
