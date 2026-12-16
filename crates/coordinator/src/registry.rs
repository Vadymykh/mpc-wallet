//! Track connected identities and dispatch commands to the appropriate wallet.

use crate::session::Session;
use crate::wallet::{Attempt, AttemptResult, Wallet};
use anyhow::{Context, Result, ensure};
use protocol::{
    Envelope, Identity, MPC_TIMEOUT, ServerMessage, SessionPurpose, WalletId,
    workflow::{Command, ConsentScope, Event},
};
use std::{collections::HashMap, io::Write, sync::Arc};
use tokio::sync::{Mutex, broadcast, mpsc, oneshot};

/// Share coordinator state across wallet connections, MPC connections and attempt monitors.
#[derive(Clone, Default)]
pub(super) struct Registry {
    /// Serialize state changes without holding the lock during network I/O.
    state: Arc<Mutex<RegistryState>>,
}

/// Everything needed to await a scheduled attempt outside the lock.
struct ScheduledAttempt {
    /// Wallet whose queue advances after completion.
    wallet_id: WalletId,
    /// Session to retire when the attempt ends.
    commitment: [u8; 32],
    /// Verified result, or a closed channel on abort.
    completion: oneshot::Receiver<AttemptResult>,
}

/// Coordinator data updated atomically by each operation.
#[derive(Default)]
struct RegistryState {
    /// Only scheduled attempts accept MPC connections.
    sessions: HashMap<[u8; 32], Session>,
    /// Wallets by canonical ID.
    wallets: HashMap<WalletId, Wallet>,
    /// One live wallet connection per authentication key.
    online: HashMap<[u8; 32], ConnectedSigner>,
}

/// A live wallet connection bound to both public keys.
struct ConnectedSigner {
    /// Both public keys covered by the login signature.
    identity: Identity,
    /// Updates queued for this connection.
    events: broadcast::Sender<Event>,
}

impl Registry {
    /// Register for updates atomically with capturing the initial snapshot.
    pub async fn subscribe(
        &self,
        identity: &Identity,
        events: broadcast::Sender<Event>,
    ) -> Result<Vec<Event>> {
        self.state.lock().await.subscribe(identity, events)
    }

    /// Process a wallet command and monitor any newly scheduled work.
    pub async fn apply_command(&self, identity: &Identity, command: Command) -> Result<()> {
        let attempt = self.state.lock().await.apply_command(identity, command)?;
        if let Some(attempt) = attempt {
            self.monitor(attempt);
        }
        Ok(())
    }

    /// Release the signer's readiness across wallets.
    pub async fn disconnect(&self, identity: &Identity) {
        self.state.lock().await.disconnect(identity);
    }

    /// Attach an authenticated signer to a scheduled attempt.
    pub async fn join_session(
        &self,
        commitment: &[u8; 32],
        index: u16,
    ) -> Result<mpsc::Receiver<ServerMessage>> {
        self.state.lock().await.session_mut(commitment)?.join(index)
    }

    /// Route an envelope within the authenticated session.
    pub async fn relay(&self, commitment: &[u8; 32], index: u16, message: Envelope) -> Result<()> {
        self.state
            .lock()
            .await
            .session_mut(commitment)?
            .relay(index, message)
    }

    /// Abort unfinished work if the session is still registered.
    pub async fn abort_session(&self, commitment: &[u8; 32]) {
        if let Some(session) = self.state.lock().await.sessions.get_mut(commitment) {
            session.abort();
        }
    }

    /// Wait outside the lock and follow this wallet's queue until it becomes idle.
    fn monitor(&self, mut attempt: ScheduledAttempt) {
        let registry = self.clone();
        tokio::spawn(async move {
            loop {
                let ScheduledAttempt {
                    wallet_id,
                    commitment,
                    completion,
                } = attempt;
                // Timeout and sender cancellation both signal failure.
                let result = tokio::time::timeout(MPC_TIMEOUT, completion)
                    .await
                    .ok()
                    .and_then(Result::ok);
                let mut state = registry.state.lock().await;
                state.finish_attempt(wallet_id, commitment, result);
                match state.schedule_next_attempt(wallet_id) {
                    Ok(Some(next)) => attempt = next,
                    Ok(None) => break,
                    Err(error) => {
                        state.notify_members(wallet_id, Event::Error(error.to_string()));
                        break;
                    }
                }
            }
        });
    }
}

impl RegistryState {
    /// Capture only joined wallets and register for subsequent changes.
    fn subscribe(
        &mut self,
        identity: &Identity,
        events: broadcast::Sender<Event>,
    ) -> Result<Vec<Event>> {
        ensure!(
            !self.online.contains_key(&identity.signing),
            "already connected"
        );
        let mut snapshot = Vec::new();
        for wallet in self.wallets.values() {
            wallet.append_snapshot(identity, &mut snapshot);
        }
        self.online.insert(
            identity.signing,
            ConnectedSigner {
                identity: identity.clone(),
                events,
            },
        );
        Ok(snapshot)
    }

    /// Reply to inspections privately. After a join or approval, notify members before
    /// scheduling work. A session setup error leaves the join or approval in place.
    fn apply_command(
        &mut self,
        identity: &Identity,
        command: Command,
    ) -> Result<Option<ScheduledAttempt>> {
        let (wallet_id, event) = match command {
            Command::InspectWallet(wallet_id) => {
                let preview = self
                    .wallets
                    .get(&wallet_id)
                    .and_then(|wallet| wallet.preview(identity))
                    .context("unknown wallet")?;
                let _ = self.online[&identity.signing].events.send(preview);
                return Ok(None);
            }
            Command::JoinWallet {
                manifest,
                nonce,
                consent,
            } => {
                ensure!(
                    manifest.signer(consent.wallet_index)? == identity,
                    "not a participant"
                );
                manifest.verify_derivation(nonce)?;
                consent.verify(&manifest, ConsentScope::JoinWallet)?;
                let wallet_id = manifest.wallet_id;
                let wallet = self
                    .wallets
                    .entry(wallet_id)
                    .or_insert_with(|| Wallet::new(manifest, nonce));
                let event = wallet.join(consent);
                let _ = writeln!(
                    std::io::stderr(),
                    "wallet_join wallet={} signer={} consent=accepted",
                    hex::encode(wallet_id.0),
                    hex::encode(identity.signing)
                );
                (wallet_id, event)
            }
            Command::ApproveTransaction {
                wallet_id,
                request,
                consent,
            } => {
                let wallet = self.wallets.get_mut(&wallet_id).context("unknown wallet")?;
                let request_id = request.id;
                let event = wallet.approve_transaction(identity, request, consent)?;
                let _ = writeln!(
                    std::io::stderr(),
                    "transaction_approval wallet={} request={} signer={} consent=accepted",
                    hex::encode(wallet_id.0),
                    hex::encode(request_id.0),
                    hex::encode(identity.signing)
                );
                (wallet_id, event)
            }
        };
        self.notify_members(wallet_id, event);
        self.schedule_next_attempt(wallet_id)
    }

    /// Keep signed approvals but release readiness when the connection ends.
    fn disconnect(&mut self, identity: &Identity) {
        self.online.remove(&identity.signing);
        let mut updates = Vec::new();
        for (id, wallet) in &mut self.wallets {
            updates.extend(
                wallet
                    .disconnect(identity)
                    .into_iter()
                    .map(|event| (*id, event)),
            );
        }
        for (id, event) in updates {
            self.notify_members(id, event);
        }
    }

    /// Notify only identities that explicitly joined this wallet.
    fn notify_members(&self, wallet_id: WalletId, event: Event) {
        for identity in self.wallets[&wallet_id].members() {
            if let Some(signer) = self
                .online
                .get(&identity.signing)
                .filter(|signer| &signer.identity == identity)
            {
                let _ = signer.events.send(event.clone());
            }
        }
    }

    /// The signed commitment identifies the wallet and, for signing, the unique attempt.
    fn session_mut(&mut self, commitment: &[u8; 32]) -> Result<&mut Session> {
        self.sessions
            .get_mut(commitment)
            .context("attempt not scheduled")
    }

    /// Start wallet creation or the next ready signing request and return immediately.
    /// Do nothing if this wallet already has an active attempt or no work is ready.
    fn schedule_next_attempt(&mut self, wallet_id: WalletId) -> Result<Option<ScheduledAttempt>> {
        let wallet = self.wallets.get_mut(&wallet_id).context("unknown wallet")?;
        let Some(attempt) = wallet.next_attempt() else {
            return Ok(None);
        };
        let purpose = match &attempt {
            Attempt::Creation => SessionPurpose::Creation,
            Attempt::Signing { context, .. } => SessionPurpose::Signing(context.clone()),
        };
        let (result_sender, completion) = oneshot::channel();
        // Leave the wallet idle if session setup fails.
        let session = Session::new(wallet.manifest(), purpose, result_sender)?;
        let event = wallet.start_attempt(attempt);
        let commitment = session.commitment;
        // Signers can join by commitment as soon as they receive the event.
        self.sessions.insert(commitment, session);
        self.notify_members(wallet_id, event);

        Ok(Some(ScheduledAttempt {
            wallet_id,
            commitment,
            completion,
        }))
    }

    /// Retire the session and publish the wallet outcome before starting further work.
    fn finish_attempt(
        &mut self,
        wallet_id: WalletId,
        commitment: [u8; 32],
        session_result: Option<AttemptResult>,
    ) {
        if let Some(mut session) = self.sessions.remove(&commitment) {
            // Notify signers on timeout. Completed and aborted sessions ignore this call.
            session.abort();
        }
        let failed = session_result.is_none();
        let wallet = self.wallets.get_mut(&wallet_id).expect("active wallet");
        let event = wallet.finish_attempt(session_result);
        self.notify_members(wallet_id, event);
        if failed {
            self.notify_members(wallet_id, Event::Error("MPC attempt failed".into()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::tests::wallet_with_two_ready_requests;
    use protocol::workflow::TransactionStatus::{self, Pending, Signing};
    use std::time::Duration;
    /// Inspect the public queue as a joined wallet member.
    fn statuses(registry: &RegistryState, id: WalletId) -> Vec<TransactionStatus> {
        let wallet = &registry.wallets[&id];
        let mut events = vec![];
        wallet.append_snapshot(wallet.members().next().unwrap(), &mut events);
        events
            .into_iter()
            .filter_map(|event| match event {
                Event::Transaction(tx) => Some(tx.status),
                _ => None,
            })
            .collect()
    }
    /// Exercise the scheduler independently of expensive distributed key generation.
    #[tokio::test]
    async fn aborting_the_active_attempt_releases_the_next_request() -> Result<()> {
        let registry = Registry::default();
        let mut guard = registry.state.lock().await;
        let wallet_id = WalletId([1; 32]);
        guard
            .wallets
            .insert(wallet_id, wallet_with_two_ready_requests(wallet_id)?);
        let attempt = guard.schedule_next_attempt(wallet_id)?.unwrap();
        registry.monitor(attempt);
        assert!(guard.schedule_next_attempt(wallet_id)?.is_none());
        assert_eq!(guard.sessions.len(), 1);
        let queue = statuses(&guard, wallet_id);
        assert!(matches!(queue[0], Signing(_)));
        assert!(matches!(queue[1], Pending));
        // Failure clears readiness for the first request and releases the next one.
        let commitment = *guard.sessions.keys().next().unwrap();
        drop(guard);
        registry.abort_session(&commitment).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let guard = registry.state.lock().await;
                let queue = statuses(&guard, wallet_id);
                if matches!(queue[1], Signing(_)) {
                    assert_eq!(guard.sessions.len(), 1);
                    assert!(matches!(queue[0], Pending));

                    return;
                }
                drop(guard);
                tokio::task::yield_now().await;
            }
        })
        .await?;
        Ok(())
    }
}
