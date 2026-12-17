use crate::database::PostgresDatabase;
use anyhow::Result;
use async_trait::async_trait;
use protocol::{
    RequestId, WalletId,
    workflow::{Consent, SigningRequest, TransactionState},
};

/// Database operations for transaction signing.
#[cfg_attr(test, mockall::automock)]
#[async_trait]
pub trait TransactionSigning: Send + Sync {
    /// Insert on first approval and preserve each signer's first approval order.
    async fn approve_request(
        &self,
        wallet_id: WalletId,
        request: &SigningRequest,
        consent: &Consent,
    ) -> Result<()>;
    /// Load a request with ordered approvals and any final signature.
    async fn get_signing_request(
        &self,
        wallet_id: WalletId,
        request_id: RequestId,
    ) -> Result<Option<TransactionState>>;
    /// Load pending requests in queue order with approvals and no connection readiness.
    async fn get_pending_signing_requests(
        &self,
        wallet_id: WalletId,
    ) -> Result<Vec<TransactionState>>;
    /// Store the verified Ethereum signature for a pending request.
    async fn complete_request(
        &self,
        wallet_id: WalletId,
        request_id: RequestId,
        signature: [u8; 65],
    ) -> Result<()>;
}

#[async_trait]
impl TransactionSigning for PostgresDatabase {
    async fn approve_request(
        &self,
        _wallet_id: WalletId,
        _request: &SigningRequest,
        _consent: &Consent,
    ) -> Result<()> {
        todo!()
    }
    async fn get_signing_request(
        &self,
        _wallet_id: WalletId,
        _request_id: RequestId,
    ) -> Result<Option<TransactionState>> {
        todo!()
    }
    async fn get_pending_signing_requests(
        &self,
        _wallet_id: WalletId,
    ) -> Result<Vec<TransactionState>> {
        todo!()
    }
    async fn complete_request(
        &self,
        _wallet_id: WalletId,
        _request_id: RequestId,
        _signature: [u8; 65],
    ) -> Result<()> {
        todo!()
    }
}
