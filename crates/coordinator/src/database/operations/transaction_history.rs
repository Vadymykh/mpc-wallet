use crate::database::PostgresDatabase;
use anyhow::Result;
use async_trait::async_trait;
use protocol::{WalletId, workflow::TransactionState};

/// Database operations for transaction history.
#[cfg_attr(test, mockall::automock)]
#[async_trait]
pub trait TransactionHistory: Send + Sync {
    /// Load pending and signed transactions in each wallet’s queue order, omitting connection readiness.
    async fn get_transactions(&self, wallet_ids: &[WalletId]) -> Result<Vec<TransactionState>>;
}

#[async_trait]
impl TransactionHistory for PostgresDatabase {
    async fn get_transactions(&self, _wallet_ids: &[WalletId]) -> Result<Vec<TransactionState>> {
        todo!()
    }
}
