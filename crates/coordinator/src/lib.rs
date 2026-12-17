//! In-memory coordinator for wallet creation and signing.

mod connection;
pub mod database;
mod registry;
mod session;
mod wallet;

use axum::{Router, routing::get};
use protocol::{MPC_ROUTE_SUFFIX, WALLET_ROUTE};
use registry::Registry;

/// Build the WebSocket router with an empty session registry.
pub fn app() -> Router {
    Router::new()
        .route(WALLET_ROUTE, get(connection::wallet::upgrade))
        .route(
            &format!("{WALLET_ROUTE}{MPC_ROUTE_SUFFIX}"),
            get(connection::mpc::upgrade),
        )
        .with_state(Registry::default())
}
