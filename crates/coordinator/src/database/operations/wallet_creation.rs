use crate::database::PostgresDatabase;
use anyhow::Result;
use async_trait::async_trait;
use protocol::{Manifest, WalletId, workflow::Consent};

/// Database operations for wallet creation.
#[cfg_attr(test, mockall::automock)]
#[async_trait]
pub trait WalletCreation: Send + Sync {
    /// Store a pending wallet and its ordered roster without a wallet public key.
    async fn initialize_wallet(&self, manifest: &Manifest, nonce: [u8; 32]) -> Result<()>;
    /// Record verified join consent once per signer in first join order.
    async fn join_wallet(&self, wallet_id: WalletId, consent: &Consent) -> Result<()>;
    /// Load creation consents in first join order.
    async fn get_wallet_consents(&self, wallet_id: WalletId) -> Result<Vec<Consent>>;
    /// Claim a pending wallet before starting key generation.
    async fn start_wallet_creation(&self, wallet_id: WalletId) -> Result<()>;
    /// Finalize a creating wallet with the agreed public key.
    async fn complete_wallet(&self, wallet_id: WalletId, public_key: [u8; 33]) -> Result<()>;
    /// Mark creation as permanently failed to prevent nonce reuse.
    async fn fail_wallet_creation(&self, wallet_id: WalletId) -> Result<()>;
}

#[async_trait]
impl WalletCreation for PostgresDatabase {
    async fn initialize_wallet(&self, _manifest: &Manifest, _nonce: [u8; 32]) -> Result<()> {
        todo!()
    }
    async fn join_wallet(&self, _wallet_id: WalletId, _consent: &Consent) -> Result<()> {
        todo!()
    }
    async fn get_wallet_consents(&self, _wallet_id: WalletId) -> Result<Vec<Consent>> {
        todo!()
    }
    async fn start_wallet_creation(&self, _wallet_id: WalletId) -> Result<()> {
        todo!()
    }
    async fn complete_wallet(&self, _wallet_id: WalletId, _public_key: [u8; 33]) -> Result<()> {
        todo!()
    }
    async fn fail_wallet_creation(&self, _wallet_id: WalletId) -> Result<()> {
        todo!()
    }
}
