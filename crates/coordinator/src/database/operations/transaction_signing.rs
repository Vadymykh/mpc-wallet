use crate::database::PostgresDatabase;
use anyhow::Result;
use async_trait::async_trait;
use protocol::{
    RequestId, WalletId,
    workflow::{Consent, SigningRequest},
};

/// Database operations for transaction signing.
#[cfg_attr(test, mockall::automock)]
#[async_trait]
pub trait TransactionSigning: Send + Sync {
    /// Insert on first approval and preserve approval order. Reject changed or signed requests.
    async fn approve_request(
        &self,
        wallet_id: WalletId,
        request: &SigningRequest,
        consent: &Consent,
    ) -> Result<()>;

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

    async fn complete_request(
        &self,
        _wallet_id: WalletId,
        _request_id: RequestId,
        _signature: [u8; 65],
    ) -> Result<()> {
        todo!()
    }
}
