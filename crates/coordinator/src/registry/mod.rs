//! Coordinate wallet commands, live connections and MPC attempts.
#[cfg(test)]
mod tests;
use crate::database::{CreationOutcome, Database};
use crate::session::Session;
use crate::wallet::{Attempt, AttemptResult, WalletRuntime};
use anyhow::{Context, Result, ensure};
use protocol::{
    Identity, MPC_TIMEOUT, WalletId,
    workflow::{
        Command, ConsentScope, Event, TransactionState, TransactionStatus, WalletState,
        WalletStatus,
    },
};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

/// Routes signer commands and coordinates MPC attempts across wallet connections.
pub(super) struct Registry {
    /// Durable wallet and signing operations.
    database: Arc<dyn Database>,
    /// Protects connection, wallet and session bookkeeping between await points.
    state: Mutex<RegistryState>,
    /// Root cancellation signal for sockets and MPC.
    pub(super) shutdown: CancellationToken,
    /// Drain upgraded sockets and monitors before closing the pool.
    pub(super) tasks: TaskTracker,
}

/// Index only connected identities, live wallets and scheduled attempts.
#[derive(Default)]
struct RegistryState {
    /// Signing keys reserved while building an initial snapshot.
    registering: HashSet<[u8; 32]>,
    /// One authenticated connection per signing key.
    online: HashMap<[u8; 32], ConnectedSigner>,
    /// Serialize commands independently for each wallet.
    wallets: HashMap<WalletId, Arc<AsyncMutex<WalletRuntime>>>,
    /// Resolve an MPC socket by the authenticated commitment.
    sessions: HashMap<[u8; 32], Arc<Session>>,
}

/// Release the login reservation and idle wallet entries on success, error or cancellation.
struct Registration<'a> {
    /// Registry that owns the reservation.
    registry: &'a Registry,
    /// Signing key unavailable to other logins.
    key: [u8; 32],
    /// Wallets whose locks may have been created during registration.
    ids: Vec<WalletId>,
}

/// An authenticated connection and the readiness to clear when it closes.
struct ConnectedSigner {
    /// Both keys covered by the login signature.
    identity: Identity,
    /// Wallet indices to clear before releasing this login.
    ready: HashMap<WalletId, u16>,
    /// Bounded outbound updates.
    events: mpsc::Sender<Event>,
    /// A slow signer must reconnect for a new snapshot.
    cancellation: CancellationToken,
}

/// One registered attempt awaiting confirmation or timeout.
struct ScheduledAttempt {
    /// Session to abort on timeout.
    session: Arc<Session>,
    /// Closed without a result on failure.
    completion: oneshot::Receiver<AttemptResult>,
}

impl Registry {
    /// Mark interrupted creations as failed and start with no live connections or attempts.
    pub(super) async fn start(database: Arc<dyn Database>) -> Result<Arc<Self>> {
        let failed = database
            .fail_interrupted_creations()
            .await
            .context("recovering interrupted wallet creations")?;
        if failed > 0 {
            tracing::warn!(failed, "Marked interrupted wallet creations as failed");
        }
        Ok(Arc::new(Self {
            database,
            state: Mutex::default(),
            shutdown: CancellationToken::new(),
            tasks: TaskTracker::new(),
        }))
    }

    /// Look up a scheduled MPC session using the commitment from the verified handshake.
    pub fn session_by_commitment(&self, commitment: &[u8; 32]) -> Result<Arc<Session>> {
        self.lock_registry_state()
            .sessions
            .get(commitment)
            .cloned()
            .context("attempt not scheduled")
    }

    /// Reserve the signing key, then subscribe while every joined wallet is locked.
    /// Only this signer can add a join, and commands start after the snapshot is sent.
    pub async fn register_signer(
        &self,
        identity: &Identity,
        cancellation: CancellationToken,
    ) -> Result<(Vec<Event>, mpsc::Receiver<Event>)> {
        let key = identity.signing;
        {
            let mut state = self.lock_registry_state();
            ensure!(
                !state.online.contains_key(&key) && state.registering.insert(key),
                "already connected"
            );
        }
        let mut registration = Registration {
            registry: self,
            key,
            ids: vec![],
        };
        cancellation
            .run_until_cancelled(async {
                registration.ids = self.database.get_joined_wallet_ids(identity).await?;
                // Overlapping registrations must acquire shared wallets in the same order.
                registration.ids.sort_unstable_by_key(|id| id.0);
                registration.ids.dedup();
                let mut wallets = HashMap::new();
                for &id in &registration.ids {
                    wallets.insert(id, self.lock_wallet(id).await);
                }
                let snapshot = self.database.get_user_snapshot(identity).await?;
                let mut initial =
                    Vec::with_capacity(snapshot.wallets.len() + snapshot.transactions.len());
                initial.extend(snapshot.wallets.into_iter().map(Event::WalletUpdated));
                for mut tx in snapshot.transactions {
                    if matches!(tx.status, TransactionStatus::Pending) {
                        wallets
                            .get(&tx.wallet_id)
                            .context("wallet membership changed during registration")?
                            .update_tx_connection_state(&mut tx);
                    }
                    initial.push(Event::Transaction(tx));
                }
                let (events, receiver) = mpsc::channel(64);
                self.lock_registry_state().online.insert(
                    key,
                    ConnectedSigner {
                        identity: identity.clone(),
                        ready: HashMap::new(),
                        events,
                        cancellation: cancellation.clone(),
                    },
                );
                Ok((initial, receiver))
            })
            .await
            .context("subscription cancelled")?
    }

    /// Clear readiness in each tracked wallet before allowing this signer to reconnect.
    /// Database failures can prevent notifications but do not preserve readiness.
    pub async fn disconnect_signer(&self, identity: &Identity) {
        let ready = {
            let mut state = self.lock_registry_state();
            let Some(signer) = state.online.get_mut(&identity.signing) else {
                return;
            };
            std::mem::take(&mut signer.ready)
        };
        for (id, index) in ready {
            let result = self
                .with_wallet_lock(id, async |wallet| {
                    let changed = wallet.clear_signer_readiness(index);
                    if !changed.is_empty() {
                        let state = self.load_wallet_state(id).await?;
                        for mut tx in self.database.get_tx_requests(id, &changed).await? {
                            wallet.update_tx_connection_state(&mut tx);
                            self.notify_joined_signers(&state, Event::Transaction(tx));
                        }
                    }
                    Ok(())
                })
                .await;
            if let Err(error) = result {
                tracing::warn!(?error, "Could not publish disconnect updates");
            }
        }
        self.lock_registry_state().online.remove(&identity.signing);
    }

    /// Authorize a preview, join or approval under the target wallet’s lock.
    /// Publish committed changes before scheduling eligible MPC work.
    pub async fn handle_wallet_command(
        self: &Arc<Self>,
        identity: &Identity,
        command: Command,
    ) -> Result<()> {
        let wallet_id = match &command {
            Command::JoinWallet { manifest, .. } => manifest.wallet_id,
            Command::InspectWallet(id) | Command::ApproveTransaction { wallet_id: id, .. } => *id,
        };
        self.with_wallet_lock(wallet_id, async move |wallet| {
            let (state, requests) = match command {
                Command::JoinWallet { manifest, consent } => {
                    let index = consent.wallet_index;
                    ensure!(manifest.signer(index)? == identity, "not a participant");
                    consent.verify(&manifest, ConsentScope::JoinWallet)?;
                    self.database.join_wallet(&manifest, &consent).await?;
                    let state = self.load_wallet_state(wallet_id).await?;
                    if state.status == WalletStatus::Pending {
                        wallet.creation_ready.insert(index);
                        self.track_ready_wallet(identity, wallet_id, index);
                    }
                    self.notify_joined_signers(&state, Event::WalletUpdated(state.clone()));
                    (state, vec![])
                }
                Command::ApproveTransaction {
                    request, consent, ..
                } => {
                    let state = self.load_wallet_state(wallet_id).await?;
                    let index = consent.wallet_index;
                    ensure!(
                        state.manifest.signer(index)? == identity,
                        "not a participant"
                    );
                    ensure!(
                        matches!(state.status, WalletStatus::Created { .. }),
                        "wallet not created"
                    );
                    ensure!(state.joined.contains(&index), "not joined");
                    ensure!(!wallet.signing(request.id), "request already started");
                    request.validate()?;
                    consent.verify(&state.manifest, ConsentScope::ApproveTransaction(&request))?;
                    self.database
                        .approve_request(wallet_id, &request, &consent)
                        .await?;
                    let mut ids: Vec<_> = wallet.signing_ready.keys().copied().collect();
                    ids.push(request.id);
                    let requests = self.database.get_tx_requests(wallet_id, &ids).await?;
                    let mut tx = requests
                        .iter()
                        .find(|tx| tx.request.id == request.id)
                        .context("missing approved request")?
                        .clone();
                    wallet
                        .signing_ready
                        .entry(request.id)
                        .or_default()
                        .insert(index);
                    self.track_ready_wallet(identity, wallet_id, index);
                    wallet.update_tx_connection_state(&mut tx);
                    self.notify_joined_signers(&state, Event::Transaction(tx));
                    (state, requests)
                }
                Command::InspectWallet(_) => {
                    let state = self.load_wallet_state(wallet_id).await?;
                    ensure!(state.manifest.signers.contains(identity), "unknown wallet");
                    self.lock_registry_state().online[&identity.signing]
                        .send(Event::Preview(state));
                    return Ok(());
                }
            };
            if let Some(attempt) = self
                .schedule_next_mpc_attempt(wallet, &state, &requests)
                .await?
            {
                self.tasks
                    .spawn(self.clone().monitor_wallet_attempts(wallet_id, attempt));
            }
            Ok(())
        })
        .await
    }

    /// Lock all registry maps. Drop the guard before awaiting any operation.
    fn lock_registry_state(&self) -> MutexGuard<'_, RegistryState> {
        self.state.lock().expect("registry lock poisoned")
    }

    /// Release the registry lock before waiting for an individual wallet.
    async fn lock_wallet(&self, id: WalletId) -> tokio::sync::OwnedMutexGuard<WalletRuntime> {
        let entry = self
            .lock_registry_state()
            .wallets
            .entry(id)
            .or_default()
            .clone();
        entry.lock_owned().await
    }

    /// Run the operation under one wallet’s lock, releasing the registry lock before waiting.
    /// Retire an idle runtime after success or failure if no other caller holds a reference.
    async fn with_wallet_lock<T>(
        &self,
        id: WalletId,
        work: impl AsyncFnOnce(&mut WalletRuntime) -> Result<T>,
    ) -> Result<T> {
        let mut wallet = self.lock_wallet(id).await;
        let result = work(&mut wallet).await;
        drop(wallet);
        self.lock_registry_state().remove_idle_wallet(id);
        result
    }

    /// Load the manifest, joined members and creation status from PostgreSQL.
    async fn load_wallet_state(&self, id: WalletId) -> Result<WalletState> {
        self.database
            .get_wallet(id)
            .await?
            .context("unknown wallet")
    }

    /// Record the signer’s wallet index for readiness cleanup on disconnect.
    fn track_ready_wallet(&self, identity: &Identity, id: WalletId, index: u16) {
        self.lock_registry_state()
            .online
            .get_mut(&identity.signing)
            .expect("authenticated signer")
            .ready
            .insert(id, index);
    }

    /// Queue the event for online members whose signing and encryption keys both match.
    fn notify_joined_signers(&self, wallet: &WalletState, event: Event) {
        let state = self.lock_registry_state();
        for &index in &wallet.joined {
            let member = &wallet.manifest.signers[usize::from(index)];
            if let Some(signer) = state
                .online
                .get(&member.signing)
                .filter(|signer| &signer.identity == member)
            {
                signer.send(event.clone());
            }
        }
    }

    /// Select eligible work and register its session before notifying joined signers.
    /// Claim creation in PostgreSQL only after session preparation succeeds.
    async fn schedule_next_mpc_attempt(
        &self,
        wallet: &mut WalletRuntime,
        state: &WalletState,
        requests: &[TransactionState],
    ) -> Result<Option<ScheduledAttempt>> {
        let Some(attempt) = wallet.plan_mpc_attempt(state, requests) else {
            return Ok(None);
        };
        if self.shutdown.is_cancelled() {
            return Ok(None);
        }
        let (sender, completion) = oneshot::channel();
        let session = Arc::new(Session::new(
            &state.manifest,
            &attempt,
            sender,
            self.shutdown.child_token(),
        )?);
        let event = match &attempt {
            Attempt::Creation => {
                let consents = self
                    .database
                    .start_wallet_creation(state.manifest.wallet_id)
                    .await?;
                wallet.creation_ready.clear();
                Event::Create(state.manifest.clone(), consents)
            }
            Attempt::Signing {
                transaction_id,
                context,
            } => {
                let mut tx = requests
                    .iter()
                    .find(|tx| tx.request.id == *transaction_id)
                    .expect("selected request")
                    .clone();
                wallet.update_tx_connection_state(&mut tx);
                tx.status = TransactionStatus::Signing(context.clone());
                Event::Transaction(tx)
            }
        };
        wallet.active = Some(attempt);
        self.lock_registry_state()
            .sessions
            .insert(session.commitment, session.clone());
        self.notify_joined_signers(state, event);
        Ok(Some(ScheduledAttempt {
            session,
            completion,
        }))
    }

    /// Wait for each attempt without holding locks and abort on timeout or shutdown.
    /// Retry finalization with the same outcome before advancing to the next attempt.
    async fn monitor_wallet_attempts(self: Arc<Self>, id: WalletId, mut attempt: ScheduledAttempt) {
        loop {
            let ScheduledAttempt {
                session,
                mut completion,
            } = attempt;
            let result = tokio::select! {
                result = &mut completion => result.ok(),
                _ = self.shutdown.run_until_cancelled(tokio::time::sleep(MPC_TIMEOUT)) => {
                    session.abort().await;
                    completion.await.ok()
                }
            };
            self.lock_registry_state()
                .sessions
                .remove(&session.commitment);
            loop {
                match self
                    .with_wallet_lock(id, async |wallet| {
                        self.finalize_mpc_attempt(id, wallet, result).await
                    })
                    .await
                {
                    Ok(Some(next)) => {
                        attempt = next;
                        break;
                    }
                    Ok(None) => return,
                    Err(error) => {
                        tracing::error!(
                            ?error, wallet_id = %hex::encode(id.0),
                            "Could not persist or read back MPC outcome"
                        );
                        if self.shutdown.is_cancelled() {
                            return;
                        }
                        self.shutdown
                            .run_until_cancelled(tokio::time::sleep(
                                std::time::Duration::from_secs(1),
                            ))
                            .await;
                    }
                }
            }
        }
    }

    /// Persist the creation outcome or verified signature, then publish the committed state.
    /// Failed signing clears readiness and leaves approvals available for a fresh attempt.
    /// Return the next scheduled attempt, if any.
    async fn finalize_mpc_attempt(
        &self,
        id: WalletId,
        wallet: &mut WalletRuntime,
        result: Option<AttemptResult>,
    ) -> Result<Option<ScheduledAttempt>> {
        let mut requests = vec![];
        let (state, event) = match wallet.active.as_ref().expect("registered attempt") {
            Attempt::Creation => {
                let outcome = match result {
                    Some(AttemptResult::PublicKey(public_key)) => {
                        CreationOutcome::Created { public_key }
                    }
                    None => CreationOutcome::Failed,
                    _ => unreachable!("creation cannot produce a signature"),
                };
                let created = matches!(outcome, CreationOutcome::Created { .. });
                self.database.finish_wallet_creation(id, outcome).await?;
                if created {
                    tracing::info!(wallet_id = %hex::encode(id.0), "Wallet created");
                } else {
                    tracing::warn!(wallet_id = %hex::encode(id.0), "Wallet creation failed");
                }
                let state = self.load_wallet_state(id).await?;
                let event = Event::WalletUpdated(state.clone());
                (state, event)
            }
            Attempt::Signing { transaction_id, .. } => {
                if let Some(result) = result {
                    let AttemptResult::Signature(signature) = result else {
                        unreachable!("signing cannot produce a wallet key")
                    };
                    self.database
                        .complete_request(id, *transaction_id, signature)
                        .await?;
                }
                let state = self.load_wallet_state(id).await?;
                let ids: Vec<_> = wallet.signing_ready.keys().copied().collect();
                requests = self.database.get_tx_requests(id, &ids).await?;
                let position = requests
                    .iter()
                    .position(|tx| tx.request.id == *transaction_id)
                    .context("missing active transaction")?;
                wallet.signing_ready.remove(transaction_id);
                (state, Event::Transaction(requests.remove(position)))
            }
        };
        wallet.active = None;
        for &index in &state.joined {
            if !wallet
                .signing_ready
                .values()
                .any(|ready| ready.contains(&index))
            {
                let member = &state.manifest.signers[usize::from(index)];
                if let Some(signer) = self.lock_registry_state().online.get_mut(&member.signing) {
                    signer.ready.remove(&id);
                }
            }
        }
        self.notify_joined_signers(&state, event);
        if result.is_none() {
            self.notify_joined_signers(&state, Event::Error("MPC attempt failed".into()));
        }
        match self
            .schedule_next_mpc_attempt(wallet, &state, &requests)
            .await
        {
            Ok(next) => Ok(next),
            Err(error) => {
                self.notify_joined_signers(&state, Event::Error(error.to_string()));
                Ok(None)
            }
        }
    }
}

impl ConnectedSigner {
    /// A missed event requires a fresh snapshot. Never wait on a full queue.
    fn send(&self, event: Event) {
        if self.events.try_send(event).is_err() {
            self.cancellation.cancel();
        }
    }
}

impl RegistryState {
    /// Exclusive ownership proves no caller holds or awaits this wallet lock.
    fn remove_idle_wallet(&mut self, id: WalletId) {
        if let Some(entry) = self.wallets.get_mut(&id).and_then(Arc::get_mut)
            && entry.get_mut().idle()
        {
            self.wallets.remove(&id);
        }
    }
}

impl Drop for Registration<'_> {
    /// The snapshot's wallet guards drop before this reservation.
    fn drop(&mut self) {
        let mut state = self.registry.lock_registry_state();
        state.registering.remove(&self.key);
        for &id in &self.ids {
            state.remove_idle_wallet(id);
        }
    }
}
