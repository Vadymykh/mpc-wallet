//! Starts the Axum coordinator and binds its WebSocket endpoint.

use anyhow::{Context, Result};
use coordinator::database::PostgresDatabase;
use std::net::SocketAddr;
use std::sync::Arc;

/// Serve both WebSocket routes on the supplied address, defaulting to loopback.
#[tokio::main]
async fn main() -> Result<()> {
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
    let database = PostgresDatabase::connect(&url)
        .await
        .context("initializing coordinator database")?;
    let app = coordinator::app(Arc::new(database)).await?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    tracing::info!("Coordinator listening on {}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}
