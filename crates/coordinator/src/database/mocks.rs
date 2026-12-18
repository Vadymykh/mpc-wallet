//! Mockall requires explicit implementations for a trait with supertraits.
use super::*;
use async_trait::async_trait;
use protocol::{
    Identity, Manifest, RequestId, WalletId,
    workflow::{Consent, SigningRequest, TransactionState, WalletState},
};

mockall::mock! {
    /// Coordinator database with explicit expectations for every workflow.
    pub Database {}
    #[async_trait]
    impl CoordinatorRecovery for Database {
        async fn fail_interrupted_creations(&self) -> Result<u64>;
    }
    #[async_trait]
    impl TransactionHistory for Database {
    /// Read selected requests in durable queue order, including a just-completed result.
    async fn get_tx_requests(&self, wallet_id: WalletId, requests: &[RequestId]) -> Result<Vec<TransactionState>>;
    }
    #[async_trait]
    impl TransactionSigning for Database {
        async fn approve_request(
            &self,
            wallet_id: WalletId,
            request: &SigningRequest,
            consent: &Consent,
        ) -> Result<()>;
        async fn complete_request(
            &self,
            wallet_id: WalletId,
            request_id: RequestId,
            signature: [u8; 65],
        ) -> Result<()>;
    }
    #[async_trait]
    impl WalletCreation for Database {
        async fn join_wallet(&self, manifest: &Manifest, consent: &Consent) -> Result<()>;
        async fn start_wallet_creation(&self, wallet_id: WalletId) -> Result<Vec<Consent>>;
        async fn finish_wallet_creation(
            &self,
            wallet_id: WalletId,
            outcome: CreationOutcome,
        ) -> Result<()>;
    }
    #[async_trait]
    impl WalletDiscovery for Database {
        async fn get_joined_wallet_ids(&self, identity: &Identity) -> Result<Vec<WalletId>>;
        async fn get_user_snapshot(&self, identity: &Identity) -> Result<UserSnapshot>;
        async fn get_wallet(&self, wallet_id: WalletId) -> Result<Option<WalletState>>;
    }
}

impl Database for MockDatabase {}
