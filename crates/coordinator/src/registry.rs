//! Track connected identities and dispatch commands to the appropriate wallet.

use crate::database::Database;
use crate::session::Session;
use crate::wallet::{AttemptResult, Wallet};
use anyhow::{Context, Result, ensure};
use protocol::{
    Identity, MPC_TIMEOUT, WalletId,
    workflow::{Command, ConsentScope, Event},
};
use std::{collections::HashMap, sync::Arc};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

/// Wallet changes take online access first, then one wallet, then the session map.
/// Subscription and disconnect take exclusive online access for a consistent snapshot.
#[derive(Clone)]
pub(super) struct Registry {
    /// Root signal for all connections and active attempts.
    pub(super) shutdown: CancellationToken,
    /// Tracks upgraded sockets and background attempt monitors.
    pub(super) tasks: TaskTracker,
    /// Shared persistence for startup recovery and wallet operations.
    database: Arc<dyn Database>,
    /// Wallets remain registered for the coordinator's lifetime.
    wallets: Arc<RwLock<HashMap<WalletId, Arc<Mutex<Wallet>>>>>,
    /// Only scheduled attempts accept MPC connections.
    sessions: Arc<RwLock<HashMap<[u8; 32], Arc<Session>>>>,
    /// One live wallet connection per authentication key.
    online: Arc<RwLock<Online>>,
}

/// Connected signers indexed by authentication key.
type Online = HashMap<[u8; 32], ConnectedSigner>;

/// Completion signal for the wallet's active attempt.
struct ScheduledAttempt {
    /// Session to close on timeout.
    session: Arc<Session>,
    /// Verified result, or a closed channel on abort.
    completion: oneshot::Receiver<AttemptResult>,
}

/// A live wallet connection bound to both public keys.
struct ConnectedSigner {
    /// Both public keys covered by the login signature.
    identity: Identity,
    /// Updates queued for this connection.
    events: mpsc::Sender<Event>,
    /// Cancel only this connection if it cannot keep up.
    cancellation: CancellationToken,
}

impl ConnectedSigner {
    /// A missed event requires a fresh snapshot. Never wait while holding wallet locks.
    fn send(&self, event: Event) {
        if self.events.try_send(event).is_err() {
            self.cancellation.cancel();
        }
    }
}

impl Registry {
    /// Recover interrupted creation attempts before exposing any routes.
    pub(super) async fn start(database: Arc<dyn Database>) -> Result<Self> {
        let registry = Self {
            shutdown: CancellationToken::new(),
            tasks: TaskTracker::new(),
            database,
            wallets: Default::default(),
            sessions: Default::default(),
            online: Default::default(),
        };
        let failed = registry
            .database
            .fail_interrupted_creations()
            .await
            .context("recovering interrupted wallet creations")?;
        if failed > 0 {
            tracing::warn!(failed, "Marked interrupted wallet creations as failed");
        }
        Ok(registry)
    }

    /// Resolve a session once per authenticated connection.
    pub async fn session(&self, commitment: &[u8; 32]) -> Result<Arc<Session>> {
        self.sessions
            .read()
            .await
            .get(commitment)
            .cloned()
            .context("attempt not scheduled")
    }

    /// Capture only joined wallets and register for subsequent changes.
    pub async fn subscribe(
        &self,
        identity: &Identity,
        cancellation: CancellationToken,
    ) -> Result<(Vec<Event>, mpsc::Receiver<Event>)> {
        let (events, receiver) = mpsc::channel(64);
        let mut online = self.online.write().await;
        ensure!(!online.contains_key(&identity.signing), "already connected");
        let mut snapshot = Vec::new();
        for wallet in self.wallets.read().await.values() {
            wallet.lock().await.append_snapshot(identity, &mut snapshot);
        }
        online.insert(
            identity.signing,
            ConnectedSigner {
                identity: identity.clone(),
                events,
                cancellation,
            },
        );
        Ok((snapshot, receiver))
    }

    /// Release readiness before the same signer can reconnect.
    pub async fn disconnect(&self, identity: &Identity) {
        let mut online = self.online.write().await;
        online.remove(&identity.signing);
        for wallet in self.wallets.read().await.values() {
            let mut wallet = wallet.lock().await;
            for event in wallet.disconnect(identity) {
                notify_members(&online, &wallet, event);
            }
        }
    }

    /// Verify consent without locks, then commit and schedule under one wallet lock.
    #[tracing::instrument(skip_all, fields(identity_id = %hex::encode(identity.signing)))]
    pub async fn apply_command(&self, identity: &Identity, command: Command) -> Result<()> {
        let (online, mut wallet, event) = match command {
            Command::InspectWallet(wallet_id) => {
                let wallet = self.wallet(wallet_id).await?;
                let online = self.online.read().await;
                let preview = wallet
                    .lock()
                    .await
                    .preview(identity)
                    .context("unknown wallet")?;
                online[&identity.signing].send(preview);
                return Ok(());
            }
            Command::JoinWallet { manifest, consent } => {
                ensure!(
                    manifest.signer(consent.wallet_index)? == identity,
                    "not a participant"
                );
                consent.verify(&manifest, ConsentScope::JoinWallet)?;
                let wallet_id = manifest.wallet_id;
                let online = self.online.read().await;
                let wallet = self
                    .wallets
                    .write()
                    .await
                    .entry(wallet_id)
                    .or_insert_with(|| Arc::new(Mutex::new(Wallet::new(manifest))))
                    .clone();
                let mut wallet = wallet.lock_owned().await;
                let event = wallet.join(consent);
                tracing::info!(wallet_id = %hex::encode(wallet_id.0), "Wallet join accepted");
                (online, wallet, event)
            }
            Command::ApproveTransaction {
                wallet_id,
                request,
                consent,
            } => {
                let wallet = self.wallet(wallet_id).await?;
                let manifest = wallet.lock().await.manifest().clone();
                ensure!(
                    manifest.signer(consent.wallet_index)? == identity,
                    "not a participant"
                );
                request.validate()?;
                consent.verify(&manifest, ConsentScope::ApproveTransaction(&request))?;
                let online = self.online.read().await;
                let mut wallet = wallet.lock_owned().await;
                let request_id = request.id;
                let event = wallet.approve_transaction(identity, request, consent)?;
                tracing::info!(wallet_id = %hex::encode(wallet_id.0), transaction_id = %hex::encode(request_id.0), "Transaction approval accepted");
                (online, wallet, event)
            }
        };
        notify_members(&online, &wallet, event);
        if let Some(attempt) = self.schedule_next_attempt(&online, &mut wallet).await? {
            self.monitor(
                tokio::sync::OwnedMutexGuard::mutex(&wallet).clone(),
                attempt,
            );
        }
        Ok(())
    }

    /// Release the map before waiting for a particular wallet.
    async fn wallet(&self, id: WalletId) -> Result<Arc<Mutex<Wallet>>> {
        self.wallets
            .read()
            .await
            .get(&id)
            .cloned()
            .context("unknown wallet")
    }

    /// Publish the attempt only after its session is available to signers.
    async fn schedule_next_attempt(
        &self,
        online: &Online,
        wallet: &mut Wallet,
    ) -> Result<Option<ScheduledAttempt>> {
        let Some(attempt) = wallet.next_attempt() else {
            return Ok(None);
        };
        let (result_sender, completion) = oneshot::channel();
        let session = Arc::new(Session::new(
            wallet.manifest(),
            &attempt,
            result_sender,
            self.shutdown.child_token(),
        )?);
        let mut sessions = self.sessions.write().await;
        if self.shutdown.is_cancelled() {
            return Ok(None);
        }
        sessions.insert(session.commitment, session.clone());
        drop(sessions);
        let event = wallet.start_attempt(attempt);
        notify_members(online, wallet, event);
        Ok(Some(ScheduledAttempt {
            session,
            completion,
        }))
    }

    /// Wait without locks and advance this wallet's queue until it becomes idle.
    fn monitor(&self, wallet: Arc<Mutex<Wallet>>, mut attempt: ScheduledAttempt) {
        let registry = self.clone();
        self.tasks.spawn(async move {
            loop {
                let ScheduledAttempt {
                    session,
                    mut completion,
                } = attempt;
                let result = tokio::select! {
                    result = &mut completion => result.ok(),
                    _ = registry.shutdown.run_until_cancelled(tokio::time::sleep(MPC_TIMEOUT)) => {
                        // Abort under the session lock, preserving any result confirmed concurrently.
                        session.abort().await;
                        completion.await.ok()
                    }
                };
                registry.sessions.write().await.remove(&session.commitment);
                let online = registry.online.read().await;
                let mut wallet = wallet.lock().await;
                let failed = result.is_none();
                let event = wallet.finish_attempt(result);
                notify_members(&online, &wallet, event);
                if failed {
                    notify_members(&online, &wallet, Event::Error("MPC attempt failed".into()));
                }
                match registry.schedule_next_attempt(&online, &mut wallet).await {
                    Ok(Some(next)) => attempt = next,
                    Ok(None) => break,
                    Err(error) => {
                        notify_members(&online, &wallet, Event::Error(error.to_string()));
                        break;
                    }
                }
            }
        });
    }
}

/// Notify only identities that explicitly joined this wallet.
fn notify_members(online: &Online, wallet: &Wallet, event: Event) {
    for identity in wallet.members() {
        if let Some(signer) = online
            .get(&identity.signing)
            .filter(|signer| &signer.identity == identity)
        {
            signer.send(event.clone());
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
    fn statuses(wallet: &Wallet) -> Vec<TransactionStatus> {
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

    /// A full wallet queue cancels only that signer, without blocking the publisher.
    #[test]
    fn slow_signer_must_reconnect() -> Result<()> {
        let shutdown = CancellationToken::new();
        let (events, _receiver) = mpsc::channel(1);
        let signer = ConnectedSigner {
            identity: wallet_with_two_ready_requests()?
                .manifest()
                .signer(0)?
                .clone(),
            events,
            cancellation: shutdown.child_token(),
        };
        signer.send(Event::Synced);
        assert!(!signer.cancellation.is_cancelled());
        signer.send(Event::Synced);
        assert!(signer.cancellation.is_cancelled());
        assert!(!shutdown.is_cancelled());
        Ok(())
    }

    /// Exercise the scheduler independently of expensive distributed key generation.
    #[tokio::test]
    async fn aborting_the_active_attempt_releases_the_next_request() -> Result<()> {
        let mut database = crate::database::MockDatabase::new();
        database
            .expect_fail_interrupted_creations()
            .once()
            .returning(|| Ok(0));
        let registry = Registry::start(Arc::new(database)).await?;
        let wallet = wallet_with_two_ready_requests()?;
        let wallet_id = wallet.manifest().wallet_id;
        let wallet = Arc::new(Mutex::new(wallet));
        registry
            .wallets
            .write()
            .await
            .insert(wallet_id, wallet.clone());
        let online = registry.online.read().await;
        let mut guard = wallet.lock().await;
        let attempt = registry
            .schedule_next_attempt(&online, &mut guard)
            .await?
            .unwrap();
        let session = attempt.session.clone();
        registry.monitor(wallet.clone(), attempt);
        assert!(
            registry
                .schedule_next_attempt(&online, &mut guard)
                .await?
                .is_none()
        );
        assert_eq!(registry.sessions.read().await.len(), 1);
        let queue = statuses(&guard);
        assert!(matches!(queue[0], Signing(_)));
        assert!(matches!(queue[1], Pending));
        // Failure clears readiness for the first request and releases the next one.
        drop(online);
        drop(guard);
        session.abort().await;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let guard = wallet.lock().await;
                let queue = statuses(&guard);
                if matches!(queue[1], Signing(_)) {
                    assert_eq!(registry.sessions.read().await.len(), 1);
                    assert!(matches!(queue[0], Pending));

                    return;
                }
                drop(guard);
                tokio::task::yield_now().await;
            }
        })
        .await?;

        registry.shutdown.cancel();
        Ok(())
    }
}
