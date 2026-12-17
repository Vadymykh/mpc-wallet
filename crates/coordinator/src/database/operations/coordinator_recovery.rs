use crate::database::PostgresDatabase;
use anyhow::Result;
use async_trait::async_trait;

/// Database operations for coordinator recovery.
#[cfg_attr(test, mockall::automock)]
#[async_trait]
pub trait CoordinatorRecovery: Send + Sync {
    /// Fail abandoned creation attempts on exclusive startup and return the affected count.
    async fn fail_interrupted_creations(&self) -> Result<u64>;
}

#[async_trait]
impl CoordinatorRecovery for PostgresDatabase {
    async fn fail_interrupted_creations(&self) -> Result<u64> {
        todo!()
    }
}
