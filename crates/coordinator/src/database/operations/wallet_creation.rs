use crate::database::PostgresDatabase;
use anyhow::Result;
use async_trait::async_trait;
use protocol::{Manifest, WalletId, workflow::Consent};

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
    async fn join_wallet(&self, _manifest: &Manifest, _consent: &Consent) -> Result<()> {
        todo!()
    }

    async fn start_wallet_creation(&self, _wallet_id: WalletId) -> Result<Vec<Consent>> {
        todo!()
    }

    async fn finish_wallet_creation(
        &self,
        _wallet_id: WalletId,
        _outcome: CreationOutcome,
    ) -> Result<()> {
        todo!()
    }
}
