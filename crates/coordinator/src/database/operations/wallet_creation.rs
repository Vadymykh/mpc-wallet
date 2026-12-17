//! Persist verified joins and enforce single-use wallet creation.
use crate::database::{
    PostgresDatabase,
    tables::{wallet_signers, wallets},
};
use anyhow::{Result, ensure};
use async_trait::async_trait;
use protocol::{
    Manifest, WalletId,
    workflow::{Consent, ConsentScope},
};

/// Terminal result of a claimed wallet creation attempt.
pub enum CreationOutcome {
    /// Participants agreed on the wallet key.
    Created {
        /// Compressed secp256k1 public key.
        public_key: [u8; 33],
    },
    /// Creation failed permanently. A retry requires a fresh wallet nonce.
    Failed,
}

/// Database operations for wallet creation.
#[cfg_attr(test, mockall::automock)]
#[async_trait]
pub trait WalletCreation: Send + Sync {
    /// Atomically initialize the roster if absent and record each signer's first verified join.
    async fn join_wallet(&self, manifest: &Manifest, consent: &Consent) -> Result<()>;

    /// Claim a fully joined pending wallet and return its consents in first join order.
    async fn start_wallet_creation(&self, wallet_id: WalletId) -> Result<Vec<Consent>>;

    /// Transition a creating wallet to its terminal state.
    async fn finish_wallet_creation(
        &self,
        wallet_id: WalletId,
        outcome: CreationOutcome,
    ) -> Result<()>;
}

#[async_trait]
impl WalletCreation for PostgresDatabase {
    async fn join_wallet(&self, manifest: &Manifest, consent: &Consent) -> Result<()> {
        consent.verify(manifest, ConsentScope::JoinWallet)?;
        let mut transaction = self.pool.begin().await?;
        if wallets::initialize_or_lock(&mut transaction, manifest).await? {
            wallet_signers::insert_roster(&mut transaction, manifest).await?;
        }
        wallet_signers::record_join(&mut transaction, manifest.wallet_id, consent).await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn start_wallet_creation(&self, wallet_id: WalletId) -> Result<Vec<Consent>> {
        let mut transaction = self.pool.begin().await?;
        ensure!(
            wallets::claim_creation(&mut transaction, wallet_id).await?,
            "wallet must be pending and fully joined"
        );
        let consents = wallet_signers::creation_consents(&mut transaction, wallet_id).await?;
        transaction.commit().await?;
        Ok(consents)
    }

    async fn finish_wallet_creation(
        &self,
        wallet_id: WalletId,
        outcome: CreationOutcome,
    ) -> Result<()> {
        let public_key = match outcome {
            CreationOutcome::Created { public_key } => {
                k256::PublicKey::from_sec1_bytes(&public_key)?;
                Some(public_key)
            }
            CreationOutcome::Failed => None,
        };
        ensure!(
            wallets::finish_creation(&self.pool, wallet_id, public_key).await?,
            "wallet creation is not in progress"
        );
        Ok(())
    }
}

#[cfg(all(test, feature = "database-tests"))]
mod tests {
    use super::*;
    use crate::database::{
        WalletDiscovery,
        operations::testing::{creation_invitation, seed_wallet},
    };
    use protocol::workflow::WalletStatus;
    use sqlx::PgPool;

    /// Concurrent first joins share one roster and retries preserve membership order.
    #[sqlx::test]
    async fn join_wallet_records_each_verified_signer_once(pool: PgPool) -> Result<()> {
        let database = PostgresDatabase { pool };
        let (manifest, consents) = creation_invitation()?;
        let id = manifest.wallet_id;
        let mut invalid = consents[0].clone();
        invalid.signature[0] ^= 1;
        assert!(database.join_wallet(&manifest, &invalid).await.is_err());
        assert!(database.get_wallet(id).await?.is_none());

        tokio::try_join!(
            database.join_wallet(&manifest, &consents[0]),
            database.join_wallet(&manifest, &consents[2]),
        )?;
        let wallet = database.get_wallet(id).await?.expect("joined wallet");
        assert_eq!(wallet.manifest, manifest);
        assert_eq!(wallet.status, WalletStatus::Pending);
        assert!(matches!(wallet.joined.as_slice(), [0, 2] | [2, 0]));

        database.join_wallet(&manifest, &consents[0]).await?;
        assert_eq!(
            database.get_wallet(id).await?.unwrap().joined,
            wallet.joined
        );
        Ok(())
    }

    /// Creation needs every signer, and only one competing caller can claim it.
    #[sqlx::test]
    async fn start_wallet_creation_claims_all_consents_in_join_order(pool: PgPool) -> Result<()> {
        let database = PostgresDatabase { pool };
        let (manifest, consents) = creation_invitation()?;
        let id = manifest.wallet_id;
        database.join_wallet(&manifest, &consents[2]).await?;
        database.join_wallet(&manifest, &consents[0]).await?;
        assert!(database.start_wallet_creation(id).await.is_err());
        database.join_wallet(&manifest, &consents[1]).await?;

        let claims = tokio::join!(
            database.start_wallet_creation(id),
            database.start_wallet_creation(id),
        );
        let claimed = match claims {
            (Ok(claimed), Err(_)) | (Err(_), Ok(claimed)) => claimed,
            _ => panic!("expected exactly one successful claim"),
        };
        assert_eq!(claimed.len(), 3);
        for (consent, index) in claimed.iter().zip([2, 0, 1]) {
            assert_eq!(consent.wallet_index, index);
            consent.verify(&manifest, ConsentScope::JoinWallet)?;
        }
        assert_eq!(
            database.get_wallet(id).await?.unwrap().status,
            WalletStatus::Creating
        );
        Ok(())
    }

    /// Success and failure are permanent and only valid after a claim.
    #[sqlx::test]
    async fn finish_wallet_creation_preserves_terminal_outcomes(pool: PgPool) -> Result<()> {
        let successful = seed_wallet(&pool, 1, &[0, 1]).await?.wallet_id;
        let failed = seed_wallet(&pool, 2, &[1, 0]).await?.wallet_id;
        let database = PostgresDatabase { pool };
        let key: [u8; 33] =
            hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")?
                .try_into()
                .unwrap();
        let created = || CreationOutcome::Created { public_key: key };
        assert!(
            database
                .finish_wallet_creation(successful, CreationOutcome::Failed)
                .await
                .is_err()
        );
        database.start_wallet_creation(successful).await?;
        let invalid = CreationOutcome::Created {
            public_key: [0; 33],
        };
        assert!(
            database
                .finish_wallet_creation(successful, invalid)
                .await
                .is_err()
        );
        database
            .finish_wallet_creation(successful, created())
            .await?;
        assert!(
            database
                .finish_wallet_creation(successful, CreationOutcome::Failed)
                .await
                .is_err()
        );
        assert_eq!(
            database.get_wallet(successful).await?.unwrap().status,
            WalletStatus::Created {
                public_key: key.to_vec()
            }
        );

        database.start_wallet_creation(failed).await?;
        database
            .finish_wallet_creation(failed, CreationOutcome::Failed)
            .await?;
        assert!(
            database
                .finish_wallet_creation(failed, created())
                .await
                .is_err()
        );
        assert!(database.start_wallet_creation(failed).await.is_err());
        assert_eq!(
            database.get_wallet(failed).await?.unwrap().status,
            WalletStatus::Failed
        );
        Ok(())
    }
}
