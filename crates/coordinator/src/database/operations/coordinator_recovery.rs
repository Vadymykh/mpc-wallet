//! Recover interrupted creation attempts before accepting new sessions.
use crate::database::{PostgresDatabase, tables::wallets};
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
        wallets::fail_interrupted_creations(&self.pool).await
    }
}

#[cfg(all(test, feature = "database-tests"))]
mod tests {
    use super::*;
    use crate::database::{
        WalletCreation, WalletDiscovery,
        operations::testing::{seed_completed_wallet, seed_wallet},
    };
    use protocol::workflow::WalletStatus;
    use sqlx::PgPool;

    /// Repeated startup recovery fails only interrupted attempts and counts each once.
    #[sqlx::test]
    async fn fail_interrupted_creations_closes_only_active_attempts(pool: PgPool) -> Result<()> {
        let pending = seed_wallet(&pool, 1, &[0]).await?.wallet_id;
        let created = seed_completed_wallet(&pool, 2, [2; 33]).await?.wallet_id;
        let interrupted = [
            seed_wallet(&pool, 3, &[0, 1]).await?.wallet_id,
            seed_wallet(&pool, 4, &[1, 0]).await?.wallet_id,
        ];
        let database = PostgresDatabase { pool };
        for id in interrupted {
            database.start_wallet_creation(id).await?;
        }

        assert_eq!(database.fail_interrupted_creations().await?, 2);
        assert_eq!(database.fail_interrupted_creations().await?, 0);
        for id in interrupted {
            assert_eq!(
                database.get_wallet(id).await?.unwrap().status,
                WalletStatus::Failed
            );
            assert!(database.start_wallet_creation(id).await.is_err());
        }
        assert_eq!(
            database.get_wallet(pending).await?.unwrap().status,
            WalletStatus::Pending
        );
        assert_eq!(
            database.get_wallet(created).await?.unwrap().status,
            WalletStatus::Created {
                public_key: vec![2; 33]
            }
        );
        Ok(())
    }
}
