//! Starts the Axum coordinator and binds its WebSocket endpoint.

use anyhow::Result;
use std::net::SocketAddr;

/// Serve both WebSocket routes on the supplied address, defaulting to loopback.
#[tokio::main]
async fn main() -> Result<()> {
    let address: SocketAddr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:8080".into())
        .parse()?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    println!("Listening on {}", listener.local_addr()?);
    axum::serve(listener, coordinator::app()).await?;
    Ok(())
}
