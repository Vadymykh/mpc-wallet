//! Connection readiness and MPC selection over committed wallet data.
#[cfg(test)]
pub(crate) mod tests;

use protocol::{
    RequestId, SigningContext,
    workflow::{TransactionState, TransactionStatus, WalletState, WalletStatus},
};
use std::collections::{BTreeSet, HashMap};

/// Only live readiness and the current attempt outlast a command.
#[derive(Default)]
pub(super) struct WalletRuntime {
    /// Members who joined on their current connection.
    pub creation_ready: BTreeSet<u16>,
    /// Request IDs with ready signers. The active request stays until completion.
    pub signing_ready: HashMap<RequestId, BTreeSet<u16>>,
    /// Blocks further scheduling until the outcome is committed.
    pub active: Option<Attempt>,
}

/// The wallet operation selected for the next MPC session.
pub(super) enum Attempt {
    /// All signers are ready to create the wallet.
    Creation,
    /// The first ready request in arrival order.
    Signing {
        /// Public request identifier for this attempt.
        transaction_id: RequestId,
        /// Fresh nonce and selected quorum.
        context: SigningContext,
    },
}

/// Public output agreed on by all MPC session participants in a successful attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AttemptResult {
    /// Wallet key confirmed after each signer stored its share.
    PublicKey([u8; 33]),
    /// Verified compact signature with Ethereum recovery parity appended.
    Signature([u8; 65]),
}

impl WalletRuntime {
    /// Retire the wallet after the last participant and attempt leave.
    pub fn idle(&self) -> bool {
        self.creation_ready.is_empty() && self.signing_ready.is_empty() && self.active.is_none()
    }

    /// An active signing request cannot accept new approvals.
    pub fn signing(&self, id: RequestId) -> bool {
        matches!(&self.active, Some(Attempt::Signing { transaction_id, .. }) if *transaction_id == id)
    }

    /// Merge volatile state into a committed transaction before publication.
    pub fn update_tx_connection_state(&self, tx: &mut TransactionState) {
        if !matches!(tx.status, TransactionStatus::Pending) {
            return;
        }
        if let Some(ready) = self.signing_ready.get(&tx.request.id) {
            tx.ready.clone_from(ready);
        }
        if let Some(Attempt::Signing {
            transaction_id,
            context,
        }) = &self.active
            && *transaction_id == tx.request.id
        {
            tx.status = TransactionStatus::Signing(context.clone());
        }
    }

    /// Remove a disconnected participant and identify transactions needing updates.
    pub fn clear_signer_readiness(&mut self, index: u16) -> Vec<RequestId> {
        self.creation_ready.remove(&index);
        let mut changed = vec![];
        self.signing_ready.retain(|id, ready| {
            if ready.remove(&index) {
                changed.push(*id);
            }
            !ready.is_empty()
                || matches!(&self.active, Some(Attempt::Signing { transaction_id, .. }) if transaction_id == id)
        });
        changed
    }

    /// Select the first eligible request in database order, using first approval order for quorum.
    pub fn plan_mpc_attempt(
        &self,
        state: &WalletState,
        requests: &[TransactionState],
    ) -> Option<Attempt> {
        if self.active.is_some() {
            return None;
        }
        match &state.status {
            WalletStatus::Pending if self.creation_ready.len() == state.manifest.signers.len() => {
                Some(Attempt::Creation)
            }
            WalletStatus::Created { public_key } => {
                let threshold = usize::from(state.manifest.threshold);
                let tx = requests.iter().find(|tx| {
                    matches!(tx.status, TransactionStatus::Pending)
                        && self
                            .signing_ready
                            .get(&tx.request.id)
                            .is_some_and(|ready| ready.len() >= threshold)
                })?;
                let ready = &self.signing_ready[&tx.request.id];
                let wallet_indices = tx
                    .approvals
                    .iter()
                    .map(|approval| approval.wallet_index)
                    .filter(|index| ready.contains(index))
                    .take(threshold)
                    .collect();
                Some(Attempt::Signing {
                    transaction_id: tx.request.id,
                    context: SigningContext {
                        nonce: rand::random(),
                        digest: tx.request.digest,
                        public_key: public_key.clone(),
                        wallet_indices,
                    },
                })
            }
            _ => None,
        }
    }
}
