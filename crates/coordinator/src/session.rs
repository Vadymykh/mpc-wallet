//! Coordinate one MPC attempt for the selected signers.
//!
//! - Wallet creation follows Joining → Auxiliary → Keygen → Completed.
//! - Signing follows Joining → Signing → Completed.
//!
//! All participants must connect before the first phase and agree on the final
//! public result. An unfinished attempt can be aborted at any point.

use crate::wallet::{Attempt, AttemptResult};
use anyhow::{Context, Result, ensure};
use protocol::{
    Destination, Envelope, Identity, Manifest, Payload, Phase, ServerMessage, SessionPurpose,
};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{Span, info, warn};

/// Coordinator state for one wallet session. Vectors use session indices.
pub(super) struct Session {
    /// Interrupt stalled participant I/O on abort or coordinator shutdown.
    pub(super) cancellation: CancellationToken,
    /// Public identities in session order.
    signers: Vec<Identity>,
    /// Session commitment used to verify that incoming envelopes belong to this attempt.
    pub(super) commitment: [u8; 32],
    /// Scheduled operation and its public inputs.
    purpose: SessionPurpose,

    /// Serialize only changes to the running protocol.
    state: Mutex<SessionState>,
}

/// Mutable progress shared by the connected signers.
struct SessionState {
    /// Public identifiers shared by the attempt's lifecycle logs.
    span: Span,
    /// Current lifecycle state and, during execution, active phase.
    status: SessionStatus,
    /// Signer state in session order, cleared after everyone confirms the result.
    participants: Vec<Participant>,

    /// First verified result, which every subsequent signer must match.
    result: Option<AttemptResult>,
    /// Report a verified result to the wallet scheduler. Dropping signals failure.
    result_sender: Option<oneshot::Sender<AttemptResult>>,
}

/// Lifecycle of one wallet session.
#[derive(PartialEq, Eq)]
enum SessionStatus {
    /// Waiting for all expected signers to authenticate.
    Joining,
    /// Relaying messages for the indicated CGGMP24 phase.
    Running(Phase),
    /// Every participant confirmed its result.
    Completed,
    /// The attempt ended without a verified result.
    Aborted,
}

/// Connection and protocol progress for one session participant.
#[derive(Default)]
struct Participant {
    /// Outbound queue, present while the signer is connected.
    sender: Option<mpsc::Sender<ServerMessage>>,
    /// Highest accepted envelope sequence from this signer. The first must exceed zero.
    last_sequence: u64,
    /// Last milestone accepted for this participant.
    progress: ParticipantProgress,
}

/// Creation requires auxiliary completion before confirmation. Signing skips that step.
#[derive(Default, PartialEq, Eq)]
enum ParticipantProgress {
    /// No milestone reported yet.
    #[default]
    Initial,
    /// Auxiliary generation finished for this signer.
    AuxiliaryComplete,
    /// Storage receipt or signature accepted.
    Confirmed,
}

impl Session {
    /// Derive the signers and commitment from the same scheduled work.
    #[tracing::instrument(name = "mpc", parent = None, skip_all, fields(
        wallet_id = %hex::encode(wallet.wallet_id.0), transaction_id, session_id, operation
    ))]
    pub(super) fn new(
        wallet: &Manifest,
        attempt: &Attempt,
        result_sender: oneshot::Sender<AttemptResult>,
        cancellation: CancellationToken,
    ) -> Result<Self> {
        let span = Span::current();
        let purpose = match attempt {
            Attempt::Creation => {
                span.record("operation", "creation");
                SessionPurpose::Creation
            }
            Attempt::Signing {
                transaction_id,
                context,
                ..
            } => {
                span.record("operation", "signing");
                span.record("transaction_id", hex::encode(transaction_id.0));
                SessionPurpose::Signing(context.clone())
            }
        };
        let signers = purpose.signers(wallet)?;
        let commitment = purpose.commitment(wallet.wallet_id)?;
        let participant_count = signers.len();
        span.record("session_id", hex::encode(commitment));
        info!(phase = %"Joining", "Phase started");
        Ok(Self {
            cancellation,
            signers,
            commitment,
            purpose,
            state: Mutex::new(SessionState {
                span,
                status: SessionStatus::Joining,
                participants: (0..participant_count)
                    .map(|_| Participant::default())
                    .collect(),
                result: None,
                result_sender: Some(result_sender),
            }),
        })
    }

    /// Attach one authenticated signer. Start only when all signers have connected.
    pub(super) async fn join(&self, session_index: u16) -> Result<mpsc::Receiver<ServerMessage>> {
        let mut state = self.state.lock().await;
        ensure!(
            state.status == SessionStatus::Joining,
            "wallet session already started or closed"
        );
        let participant = state
            .participants
            .get_mut(usize::from(session_index))
            .context("inactive signer")?;
        ensure!(participant.sender.is_none(), "signer is already connected");
        let (sender, receiver) = mpsc::channel(64);
        participant.sender = Some(sender);
        info!(parent: &state.span, identity_id = %hex::encode(self.signers[usize::from(session_index)].signing), session_index, "Signer joined session");
        if state.participants.iter().all(|peer| peer.sender.is_some()) {
            let phase = match self.purpose {
                SessionPurpose::Creation => Phase::Auxiliary,
                SessionPurpose::Signing(_) => Phase::Signing,
            };
            info!(parent: &state.span, phase = %"Joining", "Phase completed");
            if let Err(error) = state.start_phase(phase) {
                state.abort(&self.cancellation);
                return Err(error);
            }
        }
        Ok(receiver)
    }

    /// Authenticate every message before dispatching it to the active phase.
    pub(super) async fn relay(&self, sender_index: u16, envelope: Envelope) -> Result<()> {
        ensure!(
            sender_index == envelope.sender,
            "signer does not own connection"
        );
        envelope.verify(&self.signers, self.commitment)?;
        let session_index = usize::from(sender_index);
        match &envelope.payload {
            Payload::Round {
                phase, destination, ..
            } => {
                let state = self.accept_sequence(&envelope).await?;
                ensure!(
                    state.status == SessionStatus::Running(*phase),
                    "unexpected protocol phase"
                );
                match destination {
                    Destination::Broadcast => state.broadcast_envelope(session_index, envelope),
                    Destination::Private { recipient, .. } => {
                        ensure!(*recipient != sender_index, "invalid private message");
                        state.deliver(usize::from(*recipient), ServerMessage::Relay(envelope))
                    }
                }
            }
            Payload::AuxiliaryComplete => self
                .accept_sequence(&envelope)
                .await?
                .record_auxiliary_completion(session_index),
            Payload::Stored { public_key } => {
                protocol::ethereum_address(public_key)?;
                let result = AttemptResult::PublicKey(public_key.as_slice().try_into()?);
                self.accept_sequence(&envelope).await?.record_confirmation(
                    session_index,
                    envelope,
                    result,
                )
            }
            Payload::Signed { signature } => {
                let SessionPurpose::Signing(signing) = &self.purpose else {
                    anyhow::bail!("unexpected signature during wallet creation");
                };
                let parity = signing.verify(signature)?;
                let mut recoverable = signature.clone();
                recoverable.push(parity);
                self.accept_sequence(&envelope).await?.record_confirmation(
                    session_index,
                    envelope,
                    AttemptResult::Signature(recoverable.as_slice().try_into()?),
                )
            }
        }
    }

    /// Stop accepting messages from any connection to this attempt.
    pub(super) async fn abort(&self) {
        self.state.lock().await.abort(&self.cancellation);
    }

    /// Keep the replay check and dispatch atomic after cryptographic verification.
    async fn accept_sequence(
        &self,
        envelope: &Envelope,
    ) -> Result<tokio::sync::MutexGuard<'_, SessionState>> {
        let mut state = self.state.lock().await;
        let participant = state
            .participants
            .get_mut(usize::from(envelope.sender))
            .context("inactive signer")?;
        ensure!(
            envelope.sequence > participant.last_sequence,
            "replayed message"
        );
        participant.last_sequence = envelope.sequence;
        Ok(state)
    }
}

impl SessionState {
    /// Close all participant queues and signal failure to the monitor.
    fn abort(&mut self, cancellation: &CancellationToken) {
        let phase = match self.status {
            SessionStatus::Joining => "Joining".to_owned(),
            SessionStatus::Running(phase) => format!("{phase:?}"),
            SessionStatus::Completed | SessionStatus::Aborted => return,
        };
        warn!(parent: &self.span, %phase, "Phase aborted");
        self.status = SessionStatus::Aborted;
        cancellation.cancel();
        self.result_sender.take();
        self.participants.clear();
    }

    /// Start key generation only after all participants finish auxiliary generation.
    fn record_auxiliary_completion(&mut self, session_index: usize) -> Result<()> {
        let participant = &mut self.participants[session_index];
        ensure!(
            self.status == SessionStatus::Running(Phase::Auxiliary)
                && participant.progress == ParticipantProgress::Initial,
            "unexpected auxiliary completion"
        );
        participant.progress = ParticipantProgress::AuxiliaryComplete;
        if self
            .participants
            .iter()
            .all(|participant| participant.progress == ParticipantProgress::AuxiliaryComplete)
        {
            info!(parent: &self.span, phase = ?Phase::Auxiliary, "Phase completed");
            self.start_phase(Phase::Keygen)?;
        }

        Ok(())
    }

    /// Relay each matching confirmation to peers immediately. Report the result to the
    /// scheduler only after every participant confirms it.
    fn record_confirmation(
        &mut self,
        session_index: usize,
        envelope: Envelope,
        result: AttemptResult,
    ) -> Result<()> {
        let (phase, progress) = match &result {
            AttemptResult::PublicKey(_) => (Phase::Keygen, ParticipantProgress::AuxiliaryComplete),
            AttemptResult::Signature(_) => (Phase::Signing, ParticipantProgress::Initial),
        };
        ensure!(
            self.status == SessionStatus::Running(phase)
                && self.participants[session_index].progress == progress,
            "unexpected confirmation"
        );
        if let Some(first) = &self.result {
            ensure!(*first == result, "signers reported different results");
        } else {
            self.result = Some(result);
        }
        self.participants[session_index].progress = ParticipantProgress::Confirmed;
        self.broadcast_envelope(session_index, envelope)?;
        if self
            .participants
            .iter()
            .all(|participant| participant.progress == ParticipantProgress::Confirmed)
        {
            let result = self.result.take().context("missing result")?;
            if let Some(sender) = self.result_sender.take() {
                let _ = sender.send(result);
            }
            if let SessionStatus::Running(phase) = self.status {
                info!(parent: &self.span, ?phase, "Phase completed");
            }
            self.status = SessionStatus::Completed;
            self.participants.clear();
        }
        Ok(())
    }

    /// Notify every participant that the next protocol phase can begin.
    fn start_phase(&mut self, phase: Phase) -> Result<()> {
        self.status = SessionStatus::Running(phase);
        info!(parent: &self.span, ?phase, "Phase started");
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

    /// Queues a message for the signer at `session_index` without waiting for a socket write.
    /// Returns an error if the signer or its queue is unavailable, or if the queue is full.
    fn deliver(&self, session_index: usize, message: ServerMessage) -> Result<()> {
        self.participants
            .get(session_index)
            .and_then(|participant| participant.sender.as_ref())
            .context("signer unavailable")?
            .try_send(message)
            .context("signer relay queue unavailable")
    }
}
