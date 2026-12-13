//! Explicit subscriptions and wallet-scoped scheduling.
use crate::{
    receive, send,
    session::{Session, SessionId, Sessions},
};
use anyhow::{Context, Result, ensure};
use axum::{
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    response::Response,
};
use protocol::{CREATION_TIMEOUT, Identity, MAX_FRAME, ServerMessage, Signing, workflow::*};
use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};
use tokio::sync::{broadcast, oneshot};

/// Shared coordinator state. One lock serializes decisions, never network I/O.
#[derive(Default)]
pub(super) struct Registry {
    /// Only scheduled attempts accept relay connections.
    pub sessions: HashMap<SessionId, Session>,
    /// Wallets by canonical ID.
    wallets: HashMap<Id, Wallet>,
    /// One live control connection per authentication key.
    online: HashMap<Id, (Identity, broadcast::Sender<Event>)>,
}

/// Creation and signing state for one independent wallet.
struct Wallet {
    /// Joined-member snapshot.
    group: Group,
    /// Creation approvals retained across reconnects.
    joins: Vec<Consent>,
    /// Connection-scoped creation readiness.
    ready: HashSet<u16>,
    /// Pending and completed requests in arrival order.
    transactions: Vec<Pending>,
}

/// Scheduling metadata is separate from signed approvals.
struct Pending {
    /// Public request state.
    tx: Transaction,
    /// Approvers currently willing to participate in MPC.
    ready: HashSet<u16>,
}

/// Upgrade a long-lived authenticated control connection.
pub(super) async fn upgrade(State(state): State<Sessions>, ws: WebSocketUpgrade) -> Response {
    ws.max_message_size(MAX_FRAME)
        .max_frame_size(MAX_FRAME)
        .on_upgrade(move |mut socket| async move {
            if let Err(e) = connect(&mut socket, &state).await {
                let _ = write(&mut socket, &Event::Error(e.to_string())).await;
            }
        })
}

/// Serialize a control event outside the registry lock.
async fn write(socket: &mut WebSocket, event: &Event) -> Result<()> {
    socket
        .send(Message::Binary(serde_json::to_vec(event)?.into()))
        .await?;
    Ok(())
}

/// Authenticate, subscribe before taking a snapshot and release readiness on disconnect.
async fn connect(socket: &mut WebSocket, state: &Sessions) -> Result<()> {
    let challenge = rand::random();
    let login = tokio::time::timeout(Duration::from_secs(10), async {
        send(socket, ServerMessage::Challenge(challenge)).await?;
        receive::<Login>(socket).await
    })
    .await??;
    login.verify(challenge)?;
    let user = login.identity;
    let (sender, mut events) = broadcast::channel(64);
    let mut snapshot = Vec::new();
    {
        let mut db = state.lock().await;
        ensure!(!db.online.contains_key(&user.signing), "already connected");
        for wallet in db.wallets.values() {
            if wallet.member(&user).is_some() {
                snapshot.push(Event::Group(wallet.group.clone()));
                snapshot.extend(
                    wallet
                        .transactions
                        .iter()
                        .map(|p| Event::Transaction(p.tx.clone())),
                );
            }
        }
        db.online.insert(user.signing, (user.clone(), sender));
    }
    let result = async {
        for event in snapshot {
            write(socket, &event).await?;
        }
        write(socket, &Event::Synced).await?;
        loop {
            tokio::select! {
                event = events.recv() => write(socket, &event?).await?,
                command = receive::<Command>(socket) => {
                    let command = command?;
                    let result = state.lock().await.apply(state, &user, command);
                    if let Err(e) = result { write(socket, &Event::Error(e.to_string())).await?; }
                }
            }
        }
    }
    .await;
    let mut db = state.lock().await;
    db.online.remove(&user.signing);
    for wallet in db.wallets.values_mut() {
        if let Some(i) = wallet.member(&user) {
            wallet.ready.remove(&i);
            for p in &mut wallet.transactions {
                p.ready.remove(&i);
            }
        }
    }
    result
}

impl Wallet {
    /// Resolve a full public identity only after explicit opt-in.
    fn member(&self, user: &Identity) -> Option<u16> {
        self.group
            .joined
            .iter()
            .copied()
            .find(|&i| self.group.wallet.signer(i).ok() == Some(user))
    }

    /// Validate an approval before modifying the queue. First approval creates the request.
    fn approve(&mut self, user: &Identity, request: Request, consent: Consent) -> Result<usize> {
        ensure!(self.group.status == Status::Created, "wallet not created");
        ensure!(self.member(user) == Some(consent.signer), "not joined");
        request.validate()?;
        consent.verify(&self.group.wallet, Some(&request))?;
        // TODO: Define cancellation rules before adding rejection or withdrawal of approvals.
        let index = match self
            .transactions
            .iter()
            .position(|p| p.tx.request.id == request.id)
        {
            Some(index) => index,
            None => {
                self.transactions.push(Pending {
                    tx: Transaction {
                        wallet_id: self.group.wallet.wallet_id,
                        request: request.clone(),
                        approvals: vec![],
                        signing: None,
                        signature: None,
                    },
                    ready: HashSet::new(),
                });
                self.transactions.len() - 1
            }
        };
        let pending = &mut self.transactions[index];
        ensure!(pending.tx.request == request, "transaction changed");
        ensure!(
            pending.tx.signature.is_none() && pending.tx.signing.is_none(),
            "request already started"
        );
        pending.ready.insert(consent.signer);
        if !pending
            .tx
            .approvals
            .iter()
            .any(|a| a.signer == consent.signer)
        {
            pending.tx.approvals.push(consent);
        }
        Ok(index)
    }
}

impl Registry {
    /// Notify only identities that explicitly joined this wallet.
    fn notify(&self, id: Id, event: Event) {
        let group = &self.wallets[&id].group;
        for &index in &group.joined {
            let identity = &group.wallet.signers[index as usize];
            if let Some((_, sender)) = self
                .online
                .get(&identity.signing)
                .filter(|(peer, _)| peer == identity)
            {
                let _ = sender.send(event.clone());
            }
        }
    }

    /// Apply a command atomically, then look for newly eligible work.
    fn apply(&mut self, state: &Sessions, user: &Identity, command: Command) -> Result<()> {
        let id = match command {
            Command::Inspect(id) => {
                let wallet = self
                    .wallets
                    .get(&id)
                    .filter(|w| w.group.wallet.signers.contains(user))
                    .context("unknown wallet")?;
                let _ = self.online[&user.signing]
                    .1
                    .send(Event::Preview(wallet.group.clone()));
                return Ok(());
            }
            Command::Join {
                wallet,
                nonce,
                consent,
            } => {
                ensure!(wallet.signer(consent.signer)? == user, "not a participant");
                ensure!(
                    protocol::Manifest::derive(wallet.signers.clone(), wallet.threshold, nonce)?
                        == wallet,
                    "invalid wallet configuration"
                );
                consent.verify(&wallet, None)?;
                let id = wallet.wallet_id;
                let w = self.wallets.entry(id).or_insert_with(|| Wallet {
                    group: Group {
                        wallet,
                        nonce,
                        joined: vec![],
                        status: Status::Pending,
                        public_key: None,
                    },
                    ready: HashSet::new(),
                    joins: vec![],
                    transactions: vec![],
                });
                if w.group.status == Status::Pending {
                    w.ready.insert(consent.signer);
                }
                if !w.group.joined.contains(&consent.signer) {
                    w.group.joined.push(consent.signer);
                    w.joins.push(consent);
                }
                let event = Event::Group(w.group.clone());
                self.notify(id, event);
                id
            }
            Command::Approve {
                wallet_id,
                request,
                consent,
            } => {
                let w = self.wallets.get_mut(&wallet_id).context("unknown wallet")?;
                let index = w.approve(user, request, consent)?;
                let event = Event::Transaction(w.transactions[index].tx.clone());
                self.notify(wallet_id, event);
                wallet_id
            }
        };
        self.schedule(state, id)
    }

    /// Reserve exactly one attempt for the first eligible request, skipping offline quorums.
    fn schedule(&mut self, state: &Sessions, id: Id) -> Result<()> {
        let w = self.wallets.get_mut(&id).context("unknown wallet")?;
        let manifest = &w.group.wallet;
        let (key, roster, commitment, signing, event) = match w.group.status {
            Status::Pending if w.ready.len() == manifest.signers.len() => {
                w.group.status = Status::Creating;
                (
                    SessionId::Create(id),
                    manifest.clone(),
                    manifest.commitment()?,
                    None,
                    Event::Create(manifest.clone(), w.joins.clone()),
                )
            }
            Status::Created if !w.transactions.iter().any(|p| p.tx.signing.is_some()) => {
                let threshold = manifest.threshold as usize;
                let Some(p) = w
                    .transactions
                    .iter_mut()
                    .find(|p| p.tx.signature.is_none() && p.ready.len() >= threshold)
                else {
                    return Ok(());
                };
                let participants =
                    p.tx.approvals
                        .iter()
                        .map(|a| a.signer)
                        .filter(|i| p.ready.contains(i))
                        .take(threshold)
                        .collect();
                let signing = Signing {
                    nonce: rand::random(),
                    digest: p.tx.request.digest,
                    public_key: w.group.public_key.clone().context("missing wallet key")?,
                    participants,
                };
                let commitment = signing.commitment(manifest)?;
                p.tx.signing = Some(signing.clone());
                (
                    SessionId::Sign(commitment),
                    signing.roster(manifest)?,
                    commitment,
                    Some(signing),
                    Event::Transaction(p.tx.clone()),
                )
            }
            _ => return Ok(()),
        };
        let (sender, result) = oneshot::channel();
        self.sessions
            .insert(key, Session::new(roster, commitment, signing, sender));
        self.notify(id, event);
        let state = state.clone();
        tokio::spawn(async move {
            let output = tokio::time::timeout(CREATION_TIMEOUT, result)
                .await
                .ok()
                .and_then(Result::ok);
            let mut db = state.lock().await;
            if let Some(mut session) = db.sessions.remove(&key) {
                session.abort();
            }
            db.finish(id, output);
            if let Err(e) = db.schedule(&state, id) {
                db.notify(id, Event::Error(e.to_string()));
            }
        });
        Ok(())
    }

    /// Publish a verified result or require fresh readiness after a failed attempt.
    fn finish(&mut self, id: Id, output: Option<Vec<u8>>) {
        let w = self.wallets.get_mut(&id).expect("active wallet");
        let failed = output.is_none();
        let event = if w.group.status == Status::Creating {
            w.group.status = if failed {
                Status::Failed
            } else {
                Status::Created
            };
            w.group.public_key = output;
            Event::Group(w.group.clone())
        } else {
            let p = w
                .transactions
                .iter_mut()
                .find(|p| p.tx.signing.is_some())
                .expect("active signing");
            p.ready.clear();
            p.tx.signing = None;
            p.tx.signature = output;
            Event::Transaction(p.tx.clone())
        };
        self.notify(id, event);
        if failed {
            self.notify(id, Event::Error("MPC attempt failed".into()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::{Manifest, VERSION};

    /// Exercise the scheduler independently of expensive distributed key generation.
    #[tokio::test]
    async fn only_one_attempt_until_completion() -> Result<()> {
        let state = Sessions::default();
        let mut db = state.lock().await;
        let id = [1; 32];
        // RFC 8032 public test keys and the compressed secp256k1 generator.
        let keys = [
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        ];
        let signers = keys
            .iter()
            .enumerate()
            .map(|(i, key)| Identity {
                signing: hex::decode(key).unwrap().try_into().unwrap(),
                encryption: [i as u8; 32],
            })
            .collect();
        let wallet = Manifest {
            version: VERSION,
            wallet_id: id,
            threshold: 2,
            signers,
        };
        let group = Group {
            wallet,
            nonce: [0; 32],
            joined: vec![0, 1],
            status: Status::Created,
            public_key: Some(hex::decode(
                "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            )?),
        };
        let transactions = [2, 3]
            .into_iter()
            .map(|n| Pending {
                tx: Transaction {
                    wallet_id: id,
                    request: Request {
                        id: [n; 32],
                        digest: [n; 32],
                        json: "{}".into(),
                    },
                    approvals: (0..2)
                        .map(|signer| Consent {
                            signer,
                            signature: vec![],
                        })
                        .collect(),
                    signing: None,
                    signature: None,
                },
                ready: HashSet::from([0, 1]),
            })
            .collect();
        db.wallets.insert(
            id,
            Wallet {
                group,
                joins: vec![],
                ready: HashSet::new(),
                transactions,
            },
        );
        db.schedule(&state, id)?;
        db.schedule(&state, id)?;
        assert_eq!(db.sessions.len(), 1);
        let queue = &db.wallets[&id].transactions;
        assert!(queue[0].tx.signing.is_some());
        assert!(queue[1].tx.signing.is_none());
        // Failure clears readiness for the first request and releases the next one.
        db.sessions.values_mut().next().unwrap().abort();
        drop(db);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let db = state.lock().await;
                let queue = &db.wallets[&id].transactions;
                if queue[1].tx.signing.is_some() {
                    assert_eq!(db.sessions.len(), 1);
                    assert!(queue[0].tx.signing.is_none());
                    assert!(queue[0].ready.is_empty());
                    return;
                }
                drop(db);
                tokio::task::yield_now().await;
            }
        })
        .await?;
        Ok(())
    }
}
