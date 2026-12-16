//! Wallet membership, signed approvals and connection-scoped readiness.
#[cfg(test)]
pub(crate) mod tests;

mod transaction;
use anyhow::{Result, ensure};
use protocol::{
    Identity, Manifest, RequestId, SigningContext,
    workflow::{Consent, ConsentScope, Event, SigningRequest, WalletState, WalletStatus},
};
use std::collections::HashSet;
use transaction::QueuedTransaction;

/// Creation and signing state for one independent wallet.
pub(super) struct Wallet {
    /// Immutable configuration and signer order.
    manifest: Manifest,
    /// Wallet derivation nonce.
    nonce: [u8; 32],
    /// Current creation phase.
    status: WalletStatus,
    /// Creation approvals retained across reconnects.
    creation_consents: Vec<Consent>,
    /// Connection-scoped creation readiness.
    ready_members: HashSet<u16>,
    /// Pending and completed requests in arrival order.
    queue: Vec<QueuedTransaction>,
}

/// The wallet operation selected for the next MPC session.
pub(super) enum Attempt {
    /// All signers are ready to create the wallet.
    Creation,
    /// The first ready request in arrival order.
    Signing {
        /// Public request identifier for this attempt.
        transaction_id: RequestId,
        /// Position in the append-only queue.
        queue_index: usize,
        /// Fresh nonce and selected quorum.
        context: SigningContext,
    },
}

/// Public output agreed on by all MPC session participants in a successful attempt.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum AttemptResult {
    /// Wallet key confirmed after each signer stored its share.
    PublicKey(Vec<u8>),
    /// Verified compact signature with Ethereum recovery parity appended.
    Signature(Vec<u8>),
}

impl Wallet {
    /// Start with an empty membership list, even for signers in the manifest.
    pub(super) fn new(manifest: Manifest, nonce: [u8; 32]) -> Self {
        Self {
            manifest,
            nonce,
            status: WalletStatus::Pending,
            creation_consents: vec![],
            ready_members: HashSet::new(),
            queue: vec![],
        }
    }

    /// Only signers in the manifest may preview a wallet.
    pub(super) fn preview(&self, identity: &Identity) -> Option<Event> {
        self.manifest
            .signers
            .contains(identity)
            .then(|| Event::Preview(self.snapshot()))
    }

    /// Include queued and completed transactions only after explicit opt-in.
    pub(super) fn append_snapshot(&self, identity: &Identity, events: &mut Vec<Event>) {
        if self.member_index(identity).is_some() {
            events.push(Event::WalletUpdated(self.snapshot()));
            events.extend(
                self.queue
                    .iter()
                    .map(|entry| Event::Transaction(entry.transaction().clone())),
            );
        }
    }

    /// Resolve joined indices to the complete identities entitled to updates.
    pub(super) fn members(&self) -> impl Iterator<Item = &Identity> {
        self.joined_indices()
            .map(|index| &self.manifest.signers[usize::from(index)])
    }

    /// Membership follows the order of first consent across reconnects.
    fn joined_indices(&self) -> impl Iterator<Item = u16> + '_ {
        self.creation_consents
            .iter()
            .map(|consent| consent.wallet_index)
    }

    /// Expose membership without including signed creation consents.
    fn snapshot(&self) -> WalletState {
        WalletState {
            manifest: self.manifest.clone(),
            nonce: self.nonce,
            joined: self.joined_indices().collect(),
            status: self.status.clone(),
        }
    }

    /// Resolve a full identity only after explicit opt-in.
    fn member_index(&self, identity: &Identity) -> Option<u16> {
        let wallet_index = identity.index_in(&self.manifest.signers).ok()?;
        self.joined_indices().find(|&index| index == wallet_index)
    }

    /// A repeated join restores readiness without duplicating consent.
    pub(super) fn join(&mut self, consent: Consent) -> Event {
        if self.status == WalletStatus::Pending {
            self.ready_members.insert(consent.wallet_index);
        }
        if !self
            .joined_indices()
            .any(|index| index == consent.wallet_index)
        {
            self.creation_consents.push(consent);
        }
        Event::WalletUpdated(self.snapshot())
    }

    /// Validate consent before creating or updating a queued request.
    pub(super) fn approve_transaction(
        &mut self,
        identity: &Identity,
        request: SigningRequest,
        consent: Consent,
    ) -> Result<Event> {
        ensure!(
            matches!(self.status, WalletStatus::Created { .. }),
            "wallet not created"
        );
        ensure!(
            self.member_index(identity) == Some(consent.wallet_index),
            "not joined"
        );
        request.validate()?;
        consent.verify(&self.manifest, ConsentScope::ApproveTransaction(&request))?;

        let entry = match self
            .queue
            .iter()
            .position(|entry| entry.transaction().request.id == request.id)
        {
            Some(queue_index) => {
                let entry = &mut self.queue[queue_index];
                ensure!(
                    entry.transaction().request == request,
                    "transaction changed"
                );
                entry
            }
            None => {
                self.queue
                    .push(QueuedTransaction::new(self.manifest.wallet_id, request));
                self.queue.last_mut().expect("just inserted")
            }
        };
        entry.record_approval(consent)?;
        Ok(Event::Transaction(entry.transaction().clone()))
    }

    /// Readiness expires with the connection, while membership and approvals persist.
    pub(super) fn disconnect(&mut self, identity: &Identity) -> Vec<Event> {
        let mut updates = vec![];
        if let Some(wallet_index) = self.member_index(identity) {
            self.ready_members.remove(&wallet_index);
            for entry in &mut self.queue {
                if entry.disconnect(wallet_index) {
                    updates.push(Event::Transaction(entry.transaction().clone()));
                }
            }
        }
        updates
    }

    /// The immutable wallet configuration used for every attempt.
    pub(super) fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Select work without changing state until session preparation succeeds.
    pub(super) fn next_attempt(&self) -> Option<Attempt> {
        match &self.status {
            WalletStatus::Pending if self.ready_members.len() == self.manifest.signers.len() => {
                Some(Attempt::Creation)
            }
            WalletStatus::Created { public_key }
                if !self.queue.iter().any(QueuedTransaction::is_signing) =>
            {
                let threshold = usize::from(self.manifest.threshold);
                self.queue
                    .iter()
                    .enumerate()
                    .find_map(|(queue_index, entry)| {
                        let context = entry.plan_signing(threshold, public_key)?;
                        Some(Attempt::Signing {
                            transaction_id: entry.transaction().request.id,
                            queue_index,
                            context,
                        })
                    })
            }
            _ => None,
        }
    }

    /// Commit the prepared attempt before notifying wallet members.
    pub(super) fn start_attempt(&mut self, attempt: Attempt) -> Event {
        match attempt {
            Attempt::Creation => {
                self.status = WalletStatus::Creating;
                Event::Create(self.manifest.clone(), self.creation_consents.clone())
            }
            Attempt::Signing {
                queue_index,
                context,
                ..
            } => Event::Transaction(self.queue[queue_index].start_signing(context)),
        }
    }

    /// Failed creation requires a fresh wallet. Failed signing requires fresh readiness.
    pub(super) fn finish_attempt(&mut self, result: Option<AttemptResult>) -> Event {
        if self.status == WalletStatus::Creating {
            self.status = match result {
                Some(AttemptResult::PublicKey(public_key)) => WalletStatus::Created { public_key },
                None => WalletStatus::Failed,
                _ => unreachable!("creation cannot produce a signature"),
            };
            return Event::WalletUpdated(self.snapshot());
        }
        let entry = self
            .queue
            .iter_mut()
            .find(|entry| entry.is_signing())
            .expect("active signing");
        let signature = match result {
            Some(AttemptResult::Signature(signature)) => Some(signature),
            None => None,
            _ => unreachable!("signing cannot produce a public key"),
        };
        Event::Transaction(entry.finish_signing(signature))
    }
}
