//! Signed approvals, readiness and the lifecycle of one queued request.
use anyhow::{Result, ensure};
use protocol::{
    SigningContext, WalletId,
    workflow::{Consent, SigningRequest, TransactionState, TransactionStatus},
};
use std::collections::HashSet;

/// Scheduling metadata is separate from signed approvals.
pub(super) struct QueuedTransaction {
    /// Public request state.
    transaction: TransactionState,
    /// Approvers currently willing to participate in MPC.
    ready_approvers: HashSet<u16>,
}

impl QueuedTransaction {
    /// The first approval fixes the request contents for every subsequent signer.
    pub(super) fn new(wallet_id: WalletId, request: SigningRequest) -> Self {
        Self {
            transaction: TransactionState {
                wallet_id,
                request,
                approvals: vec![],
                status: TransactionStatus::Pending,
            },
            ready_approvers: HashSet::new(),
        }
    }

    /// Count each signer once and retain the order of first approval.
    pub(super) fn record_approval(&mut self, consent: Consent) -> Result<()> {
        // TODO: Define cancellation rules before adding rejection or withdrawal of approvals.
        ensure!(
            matches!(self.transaction.status, TransactionStatus::Pending),
            "request already started"
        );
        self.ready_approvers.insert(consent.wallet_index);
        if !self
            .transaction
            .approvals
            .iter()
            .any(|approval| approval.wallet_index == consent.wallet_index)
        {
            self.transaction.approvals.push(consent);
        }
        Ok(())
    }

    /// Public state for snapshots and request matching.
    pub(super) fn transaction(&self) -> &TransactionState {
        &self.transaction
    }

    /// Release only the readiness associated with this connection.
    pub(super) fn disconnect(&mut self, index: u16) {
        self.ready_approvers.remove(&index);
    }

    /// An active signing attempt blocks scheduling other requests.
    pub(super) fn is_signing(&self) -> bool {
        matches!(self.transaction.status, TransactionStatus::Signing(_))
    }

    /// Select a fresh attempt only for a pending request with a ready quorum.
    pub(super) fn plan_signing(
        &self,
        threshold: usize,
        public_key: &[u8],
    ) -> Option<SigningContext> {
        if !matches!(self.transaction.status, TransactionStatus::Pending)
            || self.ready_approvers.len() < threshold
        {
            return None;
        }
        Some(SigningContext {
            nonce: rand::random(),
            digest: self.transaction.request.digest,
            public_key: public_key.to_vec(),
            wallet_indices: self.select_quorum(threshold),
        })
    }

    /// Publish the selected quorum once session preparation succeeds.
    pub(super) fn start_signing(&mut self, signing: SigningContext) -> TransactionState {
        self.transaction.status = TransactionStatus::Signing(signing);
        self.transaction.clone()
    }

    /// A failed attempt must gather fresh readiness before retrying.
    pub(super) fn finish_signing(&mut self, signature: Option<Vec<u8>>) -> TransactionState {
        self.ready_approvers.clear();
        self.transaction.status = match signature {
            Some(bytes) => TransactionStatus::Signed(bytes),
            None => TransactionStatus::Pending,
        };
        self.transaction.clone()
    }

    /// Select the first ready quorum in signed approval order.
    fn select_quorum(&self, threshold: usize) -> Vec<u16> {
        self.transaction
            .approvals
            .iter()
            .map(|approval| approval.wallet_index)
            .filter(|wallet_index| self.ready_approvers.contains(wallet_index))
            .take(threshold)
            .collect()
    }
}
