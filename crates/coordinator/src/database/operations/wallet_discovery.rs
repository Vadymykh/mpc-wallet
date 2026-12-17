//! Assemble wallet snapshots from configuration and ordered roster reads.
use crate::database::{
    PostgresDatabase,
    conversions::wallets::assemble_wallet,
    tables::{wallet_signers, wallets},
};
use anyhow::Result;
use async_trait::async_trait;
use protocol::{Identity, WalletId, workflow::WalletState};
use std::collections::HashMap;

/// Keep configuration and membership consistent across both reads.
const SNAPSHOT: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";

/// Database operations for wallet discovery.
#[cfg_attr(test, mockall::automock)]
#[async_trait]
pub trait WalletDiscovery: Send + Sync {
    /// List only wallets explicitly joined by this identity. Both public keys must match.
    async fn get_user_wallets(&self, identity: &Identity) -> Result<Vec<WalletState>>;
    /// Load configuration and membership for a single wallet, including invitation previews.
    async fn get_wallet(&self, wallet_id: WalletId) -> Result<Option<WalletState>>;
}

#[async_trait]
impl WalletDiscovery for PostgresDatabase {
    async fn get_user_wallets(&self, identity: &Identity) -> Result<Vec<WalletState>> {
        let mut transaction = self.pool.begin_with(SNAPSHOT).await?;
        let wallets = wallets::joined_by(&mut transaction, identity).await?;
        if wallets.is_empty() {
            transaction.commit().await?;
            return Ok(Vec::new());
        }

        let ids: Vec<_> = wallets.iter().map(|wallet| wallet.id).collect();
        let signers = wallet_signers::list(&mut transaction, &ids).await?;
        transaction.commit().await?;

        let mut rosters = HashMap::with_capacity(wallets.len());
        for signer in signers {
            rosters
                .entry(signer.wallet_id)
                .or_insert_with(Vec::new)
                .push(signer);
        }

        wallets
            .into_iter()
            .map(|wallet| {
                let roster = rosters.remove(&wallet.id).unwrap_or_default();
                assemble_wallet(wallet, roster)
            })
            .collect()
    }

    async fn get_wallet(&self, wallet_id: WalletId) -> Result<Option<WalletState>> {
        let mut transaction = self.pool.begin_with(SNAPSHOT).await?;
        let Some(wallet) = wallets::get_by_id(&mut transaction, wallet_id).await? else {
            transaction.commit().await?;
            return Ok(None);
        };
        let signers = wallet_signers::list(&mut transaction, &[wallet.id]).await?;
        transaction.commit().await?;
        Ok(Some(assemble_wallet(wallet, signers)?))
    }
}

#[cfg(all(test, feature = "database-tests"))]
mod tests {
    use super::*;
    use crate::database::operations::testing::{seed_completed_wallet, seed_wallet};
    use protocol::workflow::WalletStatus;
    use sqlx::PgPool;

    /// Lookup by ID supports invitation previews and completed wallets.
    #[sqlx::test]
    async fn get_wallet_returns_the_requested_snapshot(pool: PgPool) -> Result<()> {
        let database = PostgresDatabase { pool };
        let invitation = seed_wallet(&database.pool, 1, &[1]).await?;
        let completed = seed_completed_wallet(&database.pool, 2, [2; 33]).await?;

        assert!(database.get_wallet(WalletId([0; 32])).await?.is_none());

        let preview = database
            .get_wallet(invitation.wallet_id)
            .await?
            .expect("invitation");
        assert_eq!(preview.manifest, invitation);
        assert_eq!(preview.manifest.nonce, [1; 32]);
        assert_eq!(preview.joined, [1]);
        assert_eq!(preview.status, WalletStatus::Pending);

        let wallet = database
            .get_wallet(completed.wallet_id)
            .await?
            .expect("completed wallet");
        assert_eq!(wallet.manifest, completed);
        assert_eq!(
            wallet.status,
            WalletStatus::Created {
                public_key: vec![2; 33]
            }
        );
        Ok(())
    }

    /// Only explicit joins by the exact identity appear, oldest wallet first.
    #[sqlx::test]
    async fn get_user_wallets_lists_only_joined_wallets(pool: PgPool) -> Result<()> {
        let database = PostgresDatabase { pool };
        let first = seed_completed_wallet(&database.pool, 1, [2; 33]).await?;
        seed_wallet(&database.pool, 2, &[1]).await?;
        let last = seed_wallet(&database.pool, 3, &[0]).await?;

        let mixed = Identity {
            signing: first.signer(0)?.signing,
            encryption: first.signer(1)?.encryption,
        };
        assert!(database.get_user_wallets(&mixed).await?.is_empty());

        let wallets = database.get_user_wallets(first.signer(0)?).await?;
        assert_eq!(wallets.len(), 2);
        assert_eq!(wallets[0].manifest, first);
        assert_eq!(wallets[0].joined, [1, 0]);
        assert_eq!(
            wallets[0].status,
            WalletStatus::Created {
                public_key: vec![2; 33]
            }
        );
        assert_eq!(wallets[1].manifest, last);
        assert_eq!(wallets[1].joined, [0]);
        Ok(())
    }
}
