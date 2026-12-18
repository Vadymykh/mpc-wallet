//! Read persisted transaction queues for selected wallets.
use super::SNAPSHOT;
use crate::database::{
    PostgresDatabase,
    conversions::transactions::assemble_transactions,
    tables::{signing_approvals, signing_requests},
};
use anyhow::Result;
use async_trait::async_trait;
use protocol::{RequestId, WalletId, workflow::TransactionState};

/// Database operations for transaction history.
#[async_trait]
pub trait TransactionHistory: Send + Sync {
    /// Read selected requests in durable queue order, including a just-completed result.
    async fn get_tx_requests(
        &self,
        wallet_id: WalletId,
        requests: &[RequestId],
    ) -> Result<Vec<TransactionState>>;
}

#[async_trait]
impl TransactionHistory for PostgresDatabase {
    async fn get_tx_requests(
        &self,
        wallet_id: WalletId,
        requests: &[RequestId],
    ) -> Result<Vec<TransactionState>> {
        if requests.is_empty() {
            return Ok(vec![]);
        }
        let selected: Vec<_> = requests.iter().map(|id| id.0).collect();
        let mut transaction = self.pool.begin_with(SNAPSHOT).await?;
        let result = load_transactions(&mut transaction, &[wallet_id.0], Some(&selected)).await?;
        transaction.commit().await?;
        Ok(result)
    }
}

/// Read requests and ordered approvals within the caller's snapshot.
pub(super) async fn load_transactions(
    connection: &mut sqlx::PgConnection,
    ids: &[[u8; 32]],
    selected: Option<&[[u8; 32]]>,
) -> Result<Vec<TransactionState>> {
    let requests = signing_requests::list(connection, ids, selected).await?;
    let approvals = signing_approvals::list(connection, ids, selected).await?;
    assemble_transactions(requests, approvals)
}

#[cfg(all(test, feature = "database-tests"))]
mod tests {
    use super::*;
    use crate::database::operations::testing::{seed_completed_wallet, seed_request};
    use protocol::workflow::TransactionStatus;
    use sqlx::PgPool;

    /// Wallets may reuse request IDs without sharing approvals or signatures.
    #[sqlx::test]
    async fn get_requests_restores_only_selected_rows_in_queue_order(pool: PgPool) -> Result<()> {
        let first = seed_completed_wallet(&pool, 1, [2; 33]).await?.wallet_id;
        let second = seed_completed_wallet(&pool, 2, [3; 33]).await?.wallet_id;
        let other = seed_completed_wallet(&pool, 3, [4; 33]).await?.wallet_id;
        let signed = seed_request(&pool, first, 9, &[1, 0], Some([7; 65])).await?;
        seed_request(&pool, second, 9, &[0], None).await?;
        let pending = seed_request(&pool, first, 2, &[1], None).await?;
        seed_request(&pool, other, 9, &[1], None).await?;
        let database = PostgresDatabase { pool };

        seed_request(&database.pool, first, 5, &[1], None).await?;
        assert!(database.get_tx_requests(first, &[]).await?.is_empty());
        let history = database
            .get_tx_requests(first, &[pending.id, signed.id])
            .await?;
        assert_eq!(history.len(), 2);
        assert!(history.iter().all(|tx| tx.ready.is_empty()));

        let queue: Vec<_> = history.iter().filter(|tx| tx.wallet_id == first).collect();
        assert_eq!(queue.len(), 2);
        assert_eq!(queue[0].request, signed);
        assert!(matches!(&queue[0].status, TransactionStatus::Signed(bytes) if bytes == &[7; 65]));
        assert_eq!(queue[0].approvals.len(), 2);
        assert_eq!(queue[0].approvals[0].wallet_index, 1);
        assert_eq!(queue[0].approvals[0].signature, [1; 64]);
        assert_eq!(queue[0].approvals[1].wallet_index, 0);
        assert_eq!(queue[1].request, pending);
        assert!(matches!(queue[1].status, TransactionStatus::Pending));

        let other_history = database.get_tx_requests(second, &[signed.id]).await?;
        let separate = other_history
            .iter()
            .find(|tx| tx.wallet_id == second)
            .expect("second wallet");
        assert_eq!(separate.request.id, signed.id);
        assert!(matches!(separate.status, TransactionStatus::Pending));
        assert_eq!(separate.approvals.len(), 1);
        assert_eq!(separate.approvals[0].wallet_index, 0);
        Ok(())
    }
}
