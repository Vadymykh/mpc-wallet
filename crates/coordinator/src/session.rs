//! Tracks wallet creation and signing sessions in memory.
//! Authenticates participants, coordinates phase changes, routes round messages,
//! and checks results before closing each session.

use anyhow::{Context, Result, ensure};
use protocol::{Destination, Envelope, Join, Manifest, Payload, Phase, ServerMessage};
use std::sync::Arc;
use tokio::sync::{Mutex, mpsc, oneshot};

/// In-memory session registry shared by all WebSocket connections.
pub(super) type Sessions = Arc<Mutex<crate::workflow::Registry>>;

/// Registry key that separates wallet creation attempts from signing attempts.
#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub(super) enum SessionId {
    /// Wallet creation keyed by the wallet ID in the manifest.
    Create([u8; 32]),
    /// Signing keyed by the commitment to the wallet and signing request.
    Sign([u8; 32]),
}

#[derive(Default)]
/// Connection and protocol progress for one signer in the active roster.
struct Participant {
    /// Outbound queue, present while the signer is connected.
    sender: Option<mpsc::Sender<ServerMessage>>,
    /// Highest accepted envelope sequence from this signer. The first must exceed zero.
    sequence: u64,
    /// Whether this signer has finished auxiliary generation and can start key generation.
    auxiliary_complete: bool,
    /// Whether the coordinator accepted the signer’s storage receipt or signature.
    confirmed: bool,
}

/// Authenticate before locking the registry, then start the phase once all peers join.
pub(super) async fn register(
    sessions: &Sessions,
    join: Join,
    challenge: [u8; 32],
) -> Result<(SessionId, mpsc::Receiver<ServerMessage>)> {
    join.verify(challenge)?;
    let commitment = join.commitment()?;

    let session_id = if join.signing.is_some() {
        SessionId::Sign(commitment)
    } else {
        SessionId::Create(join.manifest.wallet_id)
    };
    let index = usize::from(join.signer);
    let (tx, rx) = mpsc::channel(64);
    {
        let mut sessions = sessions.lock().await;
        let session = sessions
            .sessions
            .get_mut(&session_id)
            .context("attempt not scheduled")?;
        ensure!(session.commitment == commitment, "wallet manifest differs");
        ensure!(
            session.status == SessionStatus::Joining,
            "wallet session already started or closed"
        );
        ensure!(
            session.participants[index].sender.is_none(),
            "signer is already connected"
        );
        session.participants[index].sender = Some(tx);

        // Every roster member participates in creation, even when the signing threshold is lower.
        if session.participants.iter().all(|p| p.sender.is_some()) {
            let phase = if session.signing.is_some() {
                Phase::Signing
            } else {
                Phase::Auxiliary
            };
            session.status = SessionStatus::Running(phase);
            if let Err(error) = session.broadcast_start(phase) {
                session.abort();
                return Err(error);
            }
        }
    }
    Ok((session_id, rx))
}

#[derive(PartialEq, Eq)]
/// Lifecycle of one wallet session.
enum SessionStatus {
    /// Waiting for all expected signers to authenticate.
    Joining,
    /// Relaying messages for the indicated CGGMP24 phase.
    Running(Phase),
    /// Every participant confirmed its result.
    Ready,
    /// The attempt failed and its wallet identifier stays reserved.
    Aborted,
}

/// Coordinator state for one wallet session. Vectors use roster indices.
pub(super) struct Session {
    /// Report a verified result to the wallet scheduler. Dropping signals failure.
    result: Option<oneshot::Sender<Vec<u8>>>,
    /// Agreed final signature, including parity.
    signature: Option<Vec<u8>>,
    /// Expected wallet configuration and ordered roster.
    manifest: Manifest,
    /// Signing context used to verify results, absent during wallet creation.
    signing: Option<protocol::Signing>,
    /// Session commitment used to verify that incoming envelopes belong to this attempt.
    commitment: [u8; 32],
    /// Signer state in session order, cleared after everyone confirms the result.
    participants: Vec<Participant>,
    /// Wallet public key from the first storage confirmation, checked against later confirmations.
    public_key: Option<Vec<u8>>,
    /// Current lifecycle state and, during execution, active phase.
    status: SessionStatus,
}

impl Session {
    /// Creates a session in `Joining` state with one tracking slot per manifest signer.
    pub(super) fn new(
        manifest: Manifest,
        commitment: [u8; 32],
        signing: Option<protocol::Signing>,
        result: oneshot::Sender<Vec<u8>>,
    ) -> Self {
        let n = manifest.signers.len();
        Self {
            result: Some(result),
            signature: None,
            signing,
            commitment,
            manifest,
            participants: (0..n).map(|_| Participant::default()).collect(),
            public_key: None,
            status: SessionStatus::Joining,
        }
    }

    /// Verifies the sender and replay counter, then forwards a round or advances the session.
    pub(super) fn relay(&mut self, sender: u16, envelope: Envelope) -> Result<()> {
        ensure!(sender == envelope.sender, "signer does not own connection");
        envelope.verify(&self.manifest, self.commitment)?;
        let index = usize::from(sender);
        let participant = self
            .participants
            .get_mut(index)
            .context("inactive signer")?;
        ensure!(envelope.sequence > participant.sequence, "replayed message");
        participant.sequence = envelope.sequence;

        match &envelope.payload {
            Payload::Round {
                phase, destination, ..
            } => {
                ensure!(
                    self.status == SessionStatus::Running(*phase),
                    "unexpected protocol phase"
                );
                match destination {
                    Destination::Broadcast => self.broadcast_envelope(index, envelope)?,
                    Destination::Private { recipient, .. } => {
                        ensure!(*recipient != sender, "invalid private message");
                        self.deliver(usize::from(*recipient), ServerMessage::Relay(envelope))?;
                    }
                }
            }
            Payload::AuxiliaryComplete => {
                ensure!(
                    self.status == SessionStatus::Running(Phase::Auxiliary)
                        && !participant.auxiliary_complete,
                    "unexpected auxiliary completion"
                );
                participant.auxiliary_complete = true;
                if self.participants.iter().all(|p| p.auxiliary_complete) {
                    self.status = SessionStatus::Running(Phase::Keygen);
                    self.broadcast_start(Phase::Keygen)?;
                }
            }
            Payload::Signed { signature } => {
                ensure!(
                    self.status == SessionStatus::Running(Phase::Signing) && !participant.confirmed,
                    "unexpected signature"
                );
                let parity = self
                    .signing
                    .as_ref()
                    .context("missing signing context")?
                    .verify(signature)?;
                let mut output = signature.clone();
                output.push(parity);
                ensure!(
                    self.signature.get_or_insert_with(|| output.clone()) == &output,
                    "signature disagreement"
                );
                self.confirm(index, envelope)?;
            }
            Payload::Stored { public_key } => {
                ensure!(
                    self.status == SessionStatus::Running(Phase::Keygen) && !participant.confirmed,
                    "unexpected share confirmation"
                );
                protocol::ethereum_address(public_key)?;
                ensure!(
                    *self.public_key.get_or_insert_with(|| public_key.clone()) == *public_key,
                    "signers reported different public keys"
                );
                // Forward the signed receipt so peers can check the public key themselves.
                self.confirm(index, envelope)?;
            }
        }
        Ok(())
    }

    /// Relay a verified result and close the queues once every participant has confirmed.
    fn confirm(&mut self, index: usize, envelope: Envelope) -> Result<()> {
        self.participants[index].confirmed = true;
        self.broadcast_envelope(index, envelope)?;
        if self.participants.iter().all(|p| p.confirmed) {
            let result = self
                .signature
                .take()
                .or_else(|| self.public_key.take())
                .context("missing result")?;
            if let Some(sender) = self.result.take() {
                let _ = sender.send(result);
            }
            self.status = SessionStatus::Ready;
            self.participants.clear();
        }
        Ok(())
    }

    /// Notify every participant that the next protocol phase can begin.
    fn broadcast_start(&self, phase: Phase) -> Result<()> {
        for recipient in 0..self.participants.len() {
            self.deliver(recipient, ServerMessage::Start(phase))?;
        }
        Ok(())
    }

    /// Forwards an already verified, signed envelope to every signer except its sender.
    fn broadcast_envelope(&self, sender: usize, envelope: Envelope) -> Result<()> {
        for recipient in 0..self.participants.len() {
            if recipient != sender {
                self.deliver(recipient, ServerMessage::Relay(envelope.clone()))?;
            }
        }
        Ok(())
    }

    /// Queues a message for the signer at `index` without waiting for a socket write.
    /// Returns an error if the signer or its queue is unavailable, or if the queue is full.
    fn deliver(&self, index: usize, message: ServerMessage) -> Result<()> {
        self.participants
            .get(index)
            .and_then(|p| p.sender.as_ref())
            .context("signer unavailable")?
            .try_send(message)
            .context("signer relay queue unavailable")
    }

    /// Marks an unfinished session as aborted and tries to notify each connected signer
    /// before closing its outbound queue.
    pub(super) fn abort(&mut self) {
        if matches!(self.status, SessionStatus::Ready | SessionStatus::Aborted) {
            return;
        }
        self.status = SessionStatus::Aborted;
        self.result.take();
        for sender in self.participants.iter_mut().filter_map(|p| p.sender.take()) {
            let _ = sender.try_send(ServerMessage::Error("wallet session aborted".into()));
        }
    }
}
