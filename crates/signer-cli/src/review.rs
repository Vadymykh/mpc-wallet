//! Verified wallet snapshots and immutable signing requests for operator review.
use anyhow::{Context, Result, ensure};
use protocol::{
    RequestId, WalletId,
    workflow::{SigningRequest, TransactionState, TransactionStatus, WalletState},
};
use std::collections::HashMap;

/// Public inputs previously displayed to the operator.
#[derive(Default)]
pub(super) struct Review {
    /// Previewed or already joined wallets.
    wallets: HashMap<WalletId, WalletState>,
    /// Immutable requests by wallet and request ID.
    requests: HashMap<(WalletId, RequestId), SigningRequest>,
}

impl Review {
    /// Verify the manifest before making a snapshot available for review.
    pub(super) fn record_wallet(&mut self, wallet: WalletState) -> Result<&WalletState> {
        wallet.manifest.verify_derivation(wallet.nonce)?;
        Ok(self
            .wallets
            .entry(wallet.manifest.wallet_id)
            .insert_entry(wallet)
            .into_mut())
    }

    /// Require a preview or membership snapshot before acting by wallet ID.
    pub(super) fn wallet(&self, id: WalletId) -> Result<&WalletState> {
        self.wallets.get(&id).context("inspect wallet first")
    }

    /// Return the pending request reviewed for this wallet.
    pub(super) fn request(&self, wallet: WalletId, id: RequestId) -> Result<&SigningRequest> {
        self.requests.get(&(wallet, id)).context("unknown request")
    }

    /// Reject changed requests before signing and remove completed requests from review.
    pub(super) fn record_transaction(&mut self, transaction: &TransactionState) -> Result<()> {
        let request = &transaction.request;
        let request_key = (transaction.wallet_id, request.id);
        if let Some(reviewed) = self.requests.get(&request_key) {
            ensure!(reviewed == request, "transaction changed after review");
        }
        if let TransactionStatus::Signed(_) = &transaction.status {
            self.requests.remove(&request_key);
        } else {
            self.requests.insert(request_key, request.clone());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::Prehash;

    /// Only the reviewed request can be completed under its wallet and request ID.
    #[test]
    fn review_rejects_changed_request_and_clears_completed_request() -> Result<()> {
        let mut review = Review::default();
        let mut transaction = TransactionState {
            wallet_id: WalletId([1; 32]),
            request: SigningRequest {
                id: RequestId([2; 32]),
                digest: Prehash([3; 32]),
                json: "{}".into(),
            },
            approvals: vec![],
            ready: Default::default(),
            status: TransactionStatus::Pending,
        };
        review.record_transaction(&transaction)?;
        let (wallet, id) = (transaction.wallet_id, transaction.request.id);
        let original = transaction.request.clone();
        transaction.request.digest = Prehash([4; 32]);
        assert!(review.record_transaction(&transaction).is_err());
        assert_eq!(review.request(wallet, id)?, &original);

        transaction.request = original;
        transaction.status = TransactionStatus::Signed(vec![0; 65]);
        review.record_transaction(&transaction)?;
        assert!(review.request(wallet, id).is_err());
        Ok(())
    }
}
