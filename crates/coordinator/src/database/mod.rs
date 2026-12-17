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
        let pool = PgPool::connect(url).await?;
        sqlx::migrate!().run(&pool).await?;
        Ok(Self { pool })
    }
}
