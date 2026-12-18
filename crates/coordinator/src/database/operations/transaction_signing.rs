//! Persist immutable transaction approvals and verified Ethereum signatures.
use crate::database::{
    PostgresDatabase,
    tables::{signing_approvals, signing_requests},
};
use anyhow::{Result, ensure};
use async_trait::async_trait;
use protocol::{
    RequestId, WalletId,
    workflow::{Consent, SigningRequest},
};

/// Persist caller-authorized requests, approvals and final signatures.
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
        wallet_id: WalletId,
        request: &SigningRequest,
        consent: &Consent,
    ) -> Result<()> {
        let mut transaction = self.pool.begin().await?;
        ensure!(
            signing_requests::initialize_or_lock(&mut transaction, wallet_id, request).await?,
            "transaction changed or request already started"
        );
        signing_approvals::record(&mut transaction, wallet_id, request.id, consent).await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn complete_request(
        &self,
        wallet_id: WalletId,
        request_id: RequestId,
        signature: [u8; 65],
    ) -> Result<()> {
        ensure!(
            signing_requests::complete(&self.pool, wallet_id, request_id, signature).await?,
            "request missing or already signed"
        );
        Ok(())
    }
}

#[cfg(all(test, feature = "database-tests"))]
mod tests {
    use super::*;
    use crate::database::{
        TransactionHistory,
        operations::testing::{consent, seed_completed_wallet, seed_request},
    };
    use protocol::{Prehash, workflow::TransactionStatus};
    use sqlx::PgPool;

    /// First approval fixes both the digest and exact JSON, including whitespace.
    #[sqlx::test]
    async fn approve_request_preserves_inputs_and_first_approval_order(pool: PgPool) -> Result<()> {
        let id = seed_completed_wallet(&pool, 1, [2; 33]).await?.wallet_id;
        let database = PostgresDatabase { pool };
        let request = SigningRequest {
            id: RequestId([1; 32]),
            digest: Prehash([2; 32]),
            json: "{ }".into(),
        };
        let first = consent(1);
        let second = consent(0);
        let retry = Consent {
            wallet_index: 1,
            signature: vec![9; 64],
        };

        database.approve_request(id, &request, &first).await?;
        for changed in [
            SigningRequest {
                json: "{}".into(),
                ..request.clone()
            },
            SigningRequest {
                digest: Prehash([3; 32]),
                ..request.clone()
            },
        ] {
            assert!(
                database
                    .approve_request(id, &changed, &second)
                    .await
                    .is_err()
            );
        }
        tokio::try_join!(
            database.approve_request(id, &request, &second),
            database.approve_request(id, &request, &retry),
        )?;
        let history = database.get_tx_requests(id, &[request.id]).await?;
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].request, request);
        assert!(matches!(history[0].status, TransactionStatus::Pending));
        let approvals = &history[0].approvals;
        assert_eq!(approvals.len(), 2);
        assert_eq!(approvals[0].signature, first.signature);
        assert_eq!(approvals[1].signature, second.signature);
        Ok(())
    }

    /// Competing completions cannot overwrite the first stored signature.
    #[sqlx::test]
    async fn complete_request_finalizes_a_pending_request_once(pool: PgPool) -> Result<()> {
        let id = seed_completed_wallet(&pool, 1, [2; 33]).await?.wallet_id;
        let request = seed_request(&pool, id, 1, &[1, 0], None).await?;
        let database = PostgresDatabase { pool };
        assert!(
            database
                .complete_request(id, RequestId([9; 32]), [3; 65])
                .await
                .is_err()
        );
        let (first, second) = tokio::join!(
            database.complete_request(id, request.id, [4; 65]),
            database.complete_request(id, request.id, [5; 65]),
        );
        let expected = match (first, second) {
            (Ok(()), Err(_)) => [4; 65],
            (Err(_), Ok(())) => [5; 65],
            _ => panic!("expected exactly one completion"),
        };
        assert!(
            database
                .approve_request(id, &request, &consent(0))
                .await
                .is_err()
        );
        database.complete_request(id, request.id, expected).await?;
        let history = database.get_tx_requests(id, &[request.id]).await?;
        assert_eq!(history.len(), 1);
        assert!(
            matches!(&history[0].status, TransactionStatus::Signed(bytes) if bytes == &expected)
        );
        Ok(())
    }
}
