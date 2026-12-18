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
use tokio::net::TcpListener;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

/// One coordinator and the tasks that must finish before it exits.
pub struct Coordinator {
    /// Both WebSocket routes share one registry.
    router: Router,
    /// Stop active connections and prevent further attempts.
    shutdown: CancellationToken,
    /// Axum does not wait for upgraded WebSockets or MPC monitors.
    tasks: TaskTracker,
}

impl Coordinator {
    /// Recover interrupted creations before exposing either route.
    pub async fn start(database: Arc<dyn Database>) -> anyhow::Result<Self> {
        let registry = Registry::start(database).await?;
        Ok(Self {
            shutdown: registry.shutdown.clone(),
            tasks: registry.tasks.clone(),
            router: Router::new()
                .route(WALLET_ROUTE, get(connection::wallet::upgrade))
                .route(
                    &format!("{WALLET_ROUTE}{MPC_ROUTE_SUFFIX}"),
                    get(connection::mpc::upgrade),
                )
                .with_state(registry),
        })
    }

    /// Stop accepting connections on the supplied signal and drain existing work.
    pub async fn serve(
        self,
        listener: TcpListener,
        signal: impl Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        let shutdown = self.shutdown.clone();
        let result = axum::serve(listener, self.router)
            .with_graceful_shutdown(async move {
                signal.await;
                tracing::info!("Stopping coordinator");
                shutdown.cancel();
            })
            .await;
        self.shutdown.cancel();
        self.tasks.close();
        self.tasks.wait().await;
        result
    }
}
