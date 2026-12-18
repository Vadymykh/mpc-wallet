//! Coordinator for wallet creation and signing.

mod connection;
pub mod database;
mod registry;
mod session;
mod wallet;

use axum::{Router, routing::get};
use database::Database;
use protocol::{MPC_ROUTE_SUFFIX, WALLET_ROUTE};
use registry::Registry;
use std::sync::Arc;

/// Recover the single active coordinator before serving either WebSocket route.
pub async fn app(database: Arc<dyn Database>) -> anyhow::Result<Router> {
    let registry = Registry::start(database).await?;
    Ok(Router::new()
        .route(WALLET_ROUTE, get(connection::wallet::upgrade))
        .route(
            &format!("{WALLET_ROUTE}{MPC_ROUTE_SUFFIX}"),
            get(connection::mpc::upgrade),
        )
        .with_state(registry))
}
