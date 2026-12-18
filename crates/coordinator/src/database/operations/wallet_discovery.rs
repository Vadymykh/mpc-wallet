//! Assemble wallet snapshots from configuration and ordered roster reads.
use super::{SNAPSHOT, transaction_history::load_transactions};
use crate::database::{
    PostgresDatabase,
    conversions::wallets::assemble_wallet,
    tables::{wallet_signers, wallets},
};
use anyhow::Result;
use async_trait::async_trait;
use protocol::{
    Identity, WalletId,
    workflow::{TransactionState, WalletState},
};
use std::collections::HashMap;

/// Durable state visible to one authenticated identity at a single point in time.
#[derive(Default)]
pub struct UserSnapshot {
    /// Explicitly joined wallets, oldest first.
    pub wallets: Vec<WalletState>,
    /// Request history in per-wallet queue order, without live readiness.
    pub transactions: Vec<TransactionState>,
}

/// Database operations for wallet discovery.
#[async_trait]
pub trait WalletDiscovery: Send + Sync {
    /// Identify the wallets to lock before taking a subscription snapshot.
    async fn get_joined_wallet_ids(&self, identity: &Identity) -> Result<Vec<WalletId>>;
    /// Load joined wallets and their transactions together. Both public keys must match.
    async fn get_user_snapshot(&self, identity: &Identity) -> Result<UserSnapshot>;
    /// Load configuration and membership for a single wallet, including invitation previews.
    async fn get_wallet(&self, wallet_id: WalletId) -> Result<Option<WalletState>>;
}

#[async_trait]
impl WalletDiscovery for PostgresDatabase {
    async fn get_joined_wallet_ids(&self, identity: &Identity) -> Result<Vec<WalletId>> {
        Ok(wallet_signers::joined_wallet_ids(&self.pool, identity)
            .await?
            .into_iter()
            .map(WalletId)
            .collect())
    }

    async fn get_user_snapshot(&self, identity: &Identity) -> Result<UserSnapshot> {
        let mut transaction = self.pool.begin_with(SNAPSHOT).await?;
        let wallets = wallets::joined_by(&mut transaction, identity).await?;
        if wallets.is_empty() {
            transaction.commit().await?;
            return Ok(UserSnapshot::default());
        }

        let ids: Vec<_> = wallets.iter().map(|wallet| wallet.id).collect();
        let signers = wallet_signers::list(&mut transaction, &ids).await?;
        let transactions = load_transactions(&mut transaction, &ids, None).await?;
        transaction.commit().await?;

        let mut rosters = HashMap::with_capacity(wallets.len());
        for signer in signers {
            rosters
                .entry(signer.wallet_id)
                .or_insert_with(Vec::new)
                .push(signer);
        }

        let wallets = wallets
            .into_iter()
            .map(|wallet| {
                let roster = rosters.remove(&wallet.id).unwrap_or_default();
                assemble_wallet(wallet, roster)
            })
            .collect::<Result<_>>()?;
        Ok(UserSnapshot {
            wallets,
            transactions,
        })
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
    use crate::database::operations::testing::{seed_completed_wallet, seed_request, seed_wallet};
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
    async fn get_user_snapshot_lists_only_joined_wallets(pool: PgPool) -> Result<()> {
        let database = PostgresDatabase { pool };
        let first = seed_completed_wallet(&database.pool, 1, [2; 33]).await?;
        seed_wallet(&database.pool, 2, &[1]).await?;
        let last = seed_wallet(&database.pool, 3, &[0]).await?;

        let request = seed_request(&database.pool, first.wallet_id, 7, &[0], None).await?;
        let mixed = Identity {
            signing: first.signer(0)?.signing,
            encryption: first.signer(1)?.encryption,
        };
        assert!(database.get_joined_wallet_ids(&mixed).await?.is_empty());
        let ids = database.get_joined_wallet_ids(first.signer(0)?).await?;
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&first.wallet_id) && ids.contains(&last.wallet_id));
        let empty = database.get_user_snapshot(&mixed).await?;
        assert!(empty.wallets.is_empty());
        assert!(empty.transactions.is_empty());

        let UserSnapshot {
            wallets,
            transactions,
        } = database.get_user_snapshot(first.signer(0)?).await?;
        assert_eq!(transactions.len(), 1);
        assert_eq!(transactions[0].wallet_id, first.wallet_id);
        assert_eq!(transactions[0].request, request);
        assert!(transactions[0].ready.is_empty());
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
