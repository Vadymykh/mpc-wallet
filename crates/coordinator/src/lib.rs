//! In-memory coordinator for wallet creation.

use anyhow::{Context, Result, bail, ensure};
use axum::{
    Router,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    response::Response,
    routing::get,
};
use protocol::{
    CREATION_TIMEOUT, Envelope, Join, MAX_FRAME, Manifest, Payload, Phase, ServerMessage,
};
use rand::{RngCore, rngs::OsRng};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::{Mutex, mpsc};

type Sessions = Arc<Mutex<HashMap<[u8; 32], Session>>>;
type Sender = mpsc::Sender<ServerMessage>;

pub fn app() -> Router {
    Router::new()
        .route("/v1/wallets/ws", get(upgrade))
        .with_state(Sessions::default())
}

async fn upgrade(State(sessions): State<Sessions>, ws: WebSocketUpgrade) -> Response {
    ws.max_message_size(MAX_FRAME)
        .max_frame_size(MAX_FRAME)
        .on_upgrade(move |socket| connect(socket, sessions))
}

async fn connect(mut socket: WebSocket, sessions: Sessions) {
    if let Err(error) = connection(&mut socket, &sessions).await {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            send(&mut socket, ServerMessage::Error(error.to_string())),
        )
        .await;
    }
}

/// Authenticates a signer, registers it with its session, and pumps messages until the connection ends.
async fn connection(socket: &mut WebSocket, sessions: &Sessions) -> Result<()> {
    // Binding the join to this socket’s nonce prevents reuse of a captured join.
    let mut challenge = [0; 32];
    OsRng.try_fill_bytes(&mut challenge)?;
    let join = tokio::time::timeout(Duration::from_secs(10), async {
        send(socket, ServerMessage::Challenge(challenge)).await?;
        receive::<Join>(socket).await
    })
    .await??;
    join.verify(challenge)?;

    let wallet_id = join.manifest.wallet_id;
    let index = usize::from(join.signer);
    let (tx, mut rx) = mpsc::channel(64);
    {
        let mut sessions = sessions.lock().await;
        let session = match sessions.entry(wallet_id) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(Session::new(join.manifest.clone())?)
            }
        };
        ensure!(session.manifest == join.manifest, "wallet manifest differs");
        ensure!(
            session.status == Status::Joining,
            "wallet session already started or closed"
        );
        ensure!(
            session.peers[index].is_none(),
            "signer is already connected"
        );
        session.peers[index] = Some(tx);

        // Every roster member participates in creation, even when the signing threshold is lower.
        if session.peers.iter().all(Option::is_some) {
            session.status = Status::Running(Phase::Auxiliary);
            if let Err(error) = session.broadcast_start(Phase::Auxiliary) {
                session.abort();
                return Err(error);
            }
        }
    }

    // Socket writes happen outside the session lock so a slow client cannot hold it.
    let result = tokio::time::timeout(CREATION_TIMEOUT, async {
        loop {
            tokio::select! {
                message = rx.recv() => {
                    let Some(message) = message else { return Ok(()) };
                    send(socket, message).await?;
                }
                message = receive::<Envelope>(socket) => {
                    let message = message?;
                    let mut sessions = sessions.lock().await;
                    let session = sessions.get_mut(&wallet_id).context("missing session")?;
                    session.relay(join.signer, message)?;
                }
            }
        }
    })
    .await;

    // Losing a signer aborts an unfinished attempt. Ready sessions retain their metadata.
    if let Some(session) = sessions.lock().await.get_mut(&wallet_id) {
        session.abort();
    }
    result?
}

async fn send(socket: &mut WebSocket, message: ServerMessage) -> Result<()> {
    socket
        .send(Message::Binary(serde_json::to_vec(&message)?.into()))
        .await?;
    Ok(())
}

async fn receive<T: serde::de::DeserializeOwned>(socket: &mut WebSocket) -> Result<T> {
    while let Some(message) = socket.recv().await {
        match message? {
            Message::Binary(bytes) => return Ok(serde_json::from_slice(&bytes)?),
            Message::Ping(_) | Message::Pong(_) => {}
            Message::Close(_) => break,
            Message::Text(_) => bail!("expected a binary protocol frame"),
        }
    }
    bail!("signer disconnected")
}

#[derive(PartialEq, Eq)]
/// Lifecycle of one wallet creation attempt.
enum Status {
    /// Waiting for all expected signers to authenticate.
    Joining,
    /// Relaying messages for the indicated CGGMP24 phase.
    Running(Phase),
    /// Every signer confirmed local storage and reported the same public key.
    Ready,
    /// The attempt failed and its wallet identifier stays reserved.
    Aborted,
}

/// Coordinator state for one wallet creation attempt. Vectors use roster indices.
struct Session {
    /// Expected wallet configuration and ordered roster.
    manifest: Manifest,
    /// Manifest hash used to verify that incoming envelopes belong to this attempt.
    commitment: [u8; 32],
    /// Outbound queue for each connected signer.
    peers: Vec<Option<Sender>>,
    /// Highest accepted sequence for each sender, initially zero.
    sequence: Vec<u64>,
    /// Whether each signer has confirmed completion of the auxiliary phase.
    auxiliary_complete: Vec<bool>,
    /// Whether each signer has confirmed saving its completed share.
    stored: Vec<bool>,
    /// Wallet public key from the first storage confirmation, checked against later confirmations.
    public_key: Option<Vec<u8>>,
    /// Current lifecycle state and, during execution, active phase.
    status: Status,
}

impl Session {
    /// Creates a session in `Joining` state with one tracking slot per manifest signer.
    fn new(manifest: Manifest) -> Result<Self> {
        let n = manifest.signers.len();
        Ok(Self {
            commitment: manifest.commitment()?,
            manifest,
            peers: vec![None; n],
            sequence: vec![0; n],
            auxiliary_complete: vec![false; n],
            stored: vec![false; n],
            public_key: None,
            status: Status::Joining,
        })
    }

    /// Verifies the sender and replay counter, then forwards a round or advances the session.
    fn relay(&mut self, sender: u16, envelope: Envelope) -> Result<()> {
        ensure!(sender == envelope.sender, "signer does not own connection");
        envelope.verify(&self.manifest, self.commitment)?;
        let index = usize::from(sender);
        ensure!(envelope.sequence > self.sequence[index], "replayed message");
        self.sequence[index] = envelope.sequence;

        match &envelope.payload {
            Payload::Round {
                phase,
                recipient,
                encapsulated_key,
                ..
            } => {
                ensure!(
                    self.status == Status::Running(*phase),
                    "unexpected protocol phase"
                );
                if let Some(recipient) = recipient {
                    ensure!(
                        *recipient != sender && encapsulated_key.is_some(),
                        "invalid private message"
                    );
                    // Send private message to specific signer
                    self.deliver(usize::from(*recipient), ServerMessage::Relay(envelope))?;
                } else {
                    ensure!(encapsulated_key.is_none(), "invalid broadcast");
                    // Send message to every participant involved
                    self.broadcast_envelope(index, envelope)?;
                }
            }
            Payload::AuxiliaryComplete => {
                ensure!(
                    self.status == Status::Running(Phase::Auxiliary)
                        && !self.auxiliary_complete[index],
                    "unexpected auxiliary completion"
                );
                self.auxiliary_complete[index] = true;
                if self.auxiliary_complete.iter().all(|complete| *complete) {
                    self.status = Status::Running(Phase::Keygen);
                    self.broadcast_start(Phase::Keygen)?;
                }
            }
            Payload::Stored { public_key } => {
                ensure!(
                    self.status == Status::Running(Phase::Keygen) && !self.stored[index],
                    "unexpected share confirmation"
                );
                protocol::ethereum_address(public_key)?;
                ensure!(
                    *self.public_key.get_or_insert_with(|| public_key.clone()) == *public_key,
                    "signers reported different public keys"
                );
                // Forward the signed receipt so peers can check the public key themselves.
                self.stored[index] = true;
                self.broadcast_envelope(index, envelope)?;
                if self.stored.iter().all(|stored| *stored) {
                    self.status = Status::Ready;
                    // Close the queues so socket tasks exit after sending the final receipts.
                    self.peers.fill(None);
                }
            }
        }
        Ok(())
    }

    /// Queues a start message for every signer after the session enters the given phase.
    fn broadcast_start(&self, phase: Phase) -> Result<()> {
        for recipient in 0..self.peers.len() {
            self.deliver(recipient, ServerMessage::Start(phase))?;
        }
        Ok(())
    }

    /// Forwards an already verified, signed envelope to every signer except its sender.
    fn broadcast_envelope(&self, sender: usize, envelope: Envelope) -> Result<()> {
        for recipient in 0..self.peers.len() {
            if recipient != sender {
                self.deliver(recipient, ServerMessage::Relay(envelope.clone()))?;
            }
        }
        Ok(())
    }

    /// Queues a message for the signer at `index` without waiting for a socket write.
    /// Returns an error if the signer or its queue is unavailable, or if the queue is full.
    fn deliver(&self, index: usize, message: ServerMessage) -> Result<()> {
        self.peers
            .get(index)
            .and_then(Option::as_ref)
            .context("signer unavailable")?
            .try_send(message)
            .context("signer relay queue unavailable")
    }

    /// Marks an unfinished session as aborted and tries to notify each connected signer
    /// before closing its outbound queue.
    fn abort(&mut self) {
        if matches!(self.status, Status::Ready | Status::Aborted) {
            return;
        }
        self.status = Status::Aborted;
        for sender in self.peers.iter_mut().filter_map(Option::take) {
            let _ = sender.try_send(ServerMessage::Error("wallet creation aborted".into()));
        }
    }
}
