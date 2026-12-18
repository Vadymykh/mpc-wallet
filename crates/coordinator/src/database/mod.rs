//! PostgreSQL persistence for coordinator workflows.
//! Callers validate domain inputs and verify signatures before writing.
//! Reads decode stored values without repeating protocol validation.
mod conversions;
mod operations;
mod tables;

use anyhow::Result;
pub use operations::*;
use sqlx::PgPool;

/// All persistence capabilities required by the coordinator.
pub trait Database:
    WalletDiscovery + WalletCreation + TransactionSigning + TransactionHistory + CoordinatorRecovery
{
}

/// PostgreSQL implementation shared by coordinator tasks.
pub struct PostgresDatabase {
    /// Connections used for durable operations.
    pool: PgPool,
}

impl PostgresDatabase {
    /// Open the pool and apply embedded migrations before accepting writes.
    pub async fn connect(url: &str) -> Result<Self> {
        Self::from_pool(PgPool::connect(url).await?).await
    }

    /// Apply coordinator migrations to an existing pool, including isolated SQLx test pools.
    pub async fn from_pool(pool: PgPool) -> Result<Self> {
        sqlx::migrate!().run(&pool).await?;
        Ok(Self { pool })
    }

    /// Release PostgreSQL connections after all coordinator tasks have stopped.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

impl Database for PostgresDatabase {}

#[cfg(test)]
mod mocks;
#[cfg(test)]
pub(crate) use mocks::MockDatabase;
