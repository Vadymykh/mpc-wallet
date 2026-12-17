use crate::database::PostgresDatabase;
use anyhow::Result;
use async_trait::async_trait;
use protocol::{WalletId, workflow::TransactionState};

/// Database operations for transaction history.
#[cfg_attr(test, mockall::automock)]
#[async_trait]
pub trait TransactionHistory: Send + Sync {
    /// Read a page of completed transactions, newest first.
    async fn get_signed_transactions(
        &self,
        wallet_id: WalletId,
        offset: u32,
        limit: u32,
    ) -> Result<Vec<TransactionState>>;
}

#[async_trait]
impl TransactionHistory for PostgresDatabase {
    async fn get_signed_transactions(
        &self,
        _wallet_id: WalletId,
        _offset: u32,
        _limit: u32,
    ) -> Result<Vec<TransactionState>> {
        todo!()
    }
}
