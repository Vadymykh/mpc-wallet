//! Coordinate one MPC attempt for the selected signers.
//!
//! - Wallet creation follows Joining → Auxiliary → Keygen → Completed.
//! - Signing follows Joining → Signing → Completed.
//!
//! All participants must connect before the first phase and agree on the final
//! public result. An unfinished attempt can be aborted at any point.

use crate::wallet::AttemptResult;
use anyhow::{Context, Result, ensure};
use protocol::{
    Destination, Envelope, Identity, Manifest, Payload, Phase, ServerMessage, SessionPurpose,
};
use std::io::Write;
use tokio::sync::{mpsc, oneshot};

/// Coordinator state for one wallet session. Vectors use session indices.
pub(super) struct Session {
    /// Public identifiers shared by the attempt's lifecycle logs.
    log_context: String,
    /// Public identities in session order.
    signers: Vec<Identity>,
    /// Session commitment used to verify that incoming envelopes belong to this attempt.
    pub(super) commitment: [u8; 32],
    /// Scheduled operation and its public inputs.
    purpose: SessionPurpose,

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
    pub(super) fn new(
        wallet: &Manifest,
        purpose: SessionPurpose,
        result_sender: oneshot::Sender<AttemptResult>,
    ) -> Result<Self> {
        let signers = purpose.signers(wallet)?;
        let commitment = purpose.commitment(wallet)?;
        let participant_count = signers.len();
        let operation = match purpose {
            SessionPurpose::Creation => "creation",
            SessionPurpose::Signing(_) => "signing",
        };
        let log_context = format!(
            "wallet={} session={} operation={operation}",
            hex::encode(wallet.wallet_id.0),
            hex::encode(commitment)
        );
        let _ = writeln!(
            std::io::stderr(),
            "mpc_phase {log_context} phase=Joining status=started"
        );
        Ok(Self {
            log_context,
            signers,
            commitment,
            purpose,
            status: SessionStatus::Joining,
            participants: (0..participant_count)
                .map(|_| Participant::default())
                .collect(),
            result: None,
            result_sender: Some(result_sender),
        })
    }

    /// Attach one authenticated signer. Start only when all signers have connected.
    pub(super) fn join(&mut self, session_index: u16) -> Result<mpsc::Receiver<ServerMessage>> {
        ensure!(
            self.status == SessionStatus::Joining,
            "wallet session already started or closed"
        );
        let participant = self
            .participants
            .get_mut(usize::from(session_index))
            .context("inactive signer")?;
        ensure!(participant.sender.is_none(), "signer is already connected");
        let (sender, receiver) = mpsc::channel(64);
        participant.sender = Some(sender);
        let _ = writeln!(
            std::io::stderr(),
            "mpc_join {} signer={} index={session_index}",
            self.log_context,
            hex::encode(self.signers[usize::from(session_index)].signing)
        );
        if self.participants.iter().all(|peer| peer.sender.is_some()) {
            let phase = match self.purpose {
                SessionPurpose::Creation => Phase::Auxiliary,
                SessionPurpose::Signing(_) => Phase::Signing,
            };
            let _ = writeln!(
                std::io::stderr(),
                "mpc_phase {} phase=Joining status=finished",
                self.log_context
            );
            if let Err(error) = self.start_phase(phase) {
                self.abort();
                return Err(error);
            }
        }
        Ok(receiver)
    }

    /// Authenticate every message before dispatching it to the active phase.
    pub(super) fn relay(&mut self, sender_index: u16, envelope: Envelope) -> Result<()> {
        let session_index = self.verify_envelope(sender_index, &envelope)?;
        match &envelope.payload {
            Payload::Round {
                phase, destination, ..
            } => {
                ensure!(
                    self.status == SessionStatus::Running(*phase),
                    "unexpected protocol phase"
                );
                match destination {
                    Destination::Broadcast => self.broadcast_envelope(session_index, envelope),
                    Destination::Private { recipient, .. } => {
                        ensure!(*recipient != sender_index, "invalid private message");
                        self.deliver(usize::from(*recipient), ServerMessage::Relay(envelope))
                    }
                }
            }
            Payload::AuxiliaryComplete => self.record_auxiliary_completion(session_index),
            Payload::Stored { public_key } => {
                let result = self.verify_storage_receipt(session_index, public_key)?;
                self.record_confirmation(session_index, envelope, result)
            }
            Payload::Signed { signature } => {
                let result = self.verify_signature(session_index, signature)?;
                self.record_confirmation(session_index, envelope, result)
            }
        }
    }

    /// Marks an unfinished session as aborted and tries to notify each connected signer
    /// before closing its outbound queue.
    pub(super) fn abort(&mut self) {
        let phase = match self.status {
            SessionStatus::Joining => "Joining".to_owned(),
            SessionStatus::Running(phase) => format!("{phase:?}"),
            SessionStatus::Completed | SessionStatus::Aborted => return,
        };
        let _ = writeln!(
            std::io::stderr(),
            "mpc_phase {} phase={phase} status=aborted",
            self.log_context
        );
        self.status = SessionStatus::Aborted;
        self.result_sender.take();
        for sender in self
            .participants
            .iter_mut()
            .filter_map(|participant| participant.sender.take())
        {
            let _ = sender.try_send(ServerMessage::Error("wallet session aborted".into()));
        }
    }

    /// Check the connection, signature and replay counter before returning the session index.
    fn verify_envelope(&mut self, sender_index: u16, envelope: &Envelope) -> Result<usize> {
        ensure!(
            sender_index == envelope.sender,
            "signer does not own connection"
        );
        envelope.verify(&self.signers, self.commitment)?;
        let session_index = usize::from(sender_index);
        let participant = self
            .participants
            .get_mut(session_index)
            .context("inactive signer")?;
        ensure!(
            envelope.sequence > participant.last_sequence,
            "replayed message"
        );
        participant.last_sequence = envelope.sequence;
        Ok(session_index)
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
            let _ = writeln!(
                std::io::stderr(),
                "mpc_phase {} phase=Auxiliary status=finished",
                self.log_context
            );
            self.start_phase(Phase::Keygen)?;
        }

        Ok(())
    }

    /// Accept storage receipts only after auxiliary generation and key validation.
    fn verify_storage_receipt(
        &self,
        session_index: usize,
        public_key: &[u8],
    ) -> Result<AttemptResult> {
        ensure!(
            self.status == SessionStatus::Running(Phase::Keygen)
                && self.participants[session_index].progress
                    == ParticipantProgress::AuxiliaryComplete,
            "unexpected share confirmation"
        );
        protocol::ethereum_address(public_key)?;
        Ok(AttemptResult::PublicKey(public_key.to_vec()))
    }

    /// Verify the signature and include recovery parity in the value peers must agree on.
    fn verify_signature(&self, session_index: usize, signature: &[u8]) -> Result<AttemptResult> {
        ensure!(
            self.status == SessionStatus::Running(Phase::Signing)
                && self.participants[session_index].progress == ParticipantProgress::Initial,
            "unexpected signature"
        );
        let SessionPurpose::Signing(signing) = &self.purpose else {
            anyhow::bail!("unexpected signature during wallet creation");
        };
        let parity = signing.verify(signature)?;
        let mut recoverable_signature = signature.to_vec();
        recoverable_signature.push(parity);
        Ok(AttemptResult::Signature(recoverable_signature))
    }

    /// Relay each matching confirmation to peers immediately. Report the result to the
    /// scheduler only after every participant confirms it.
    fn record_confirmation(
        &mut self,
        session_index: usize,
        envelope: Envelope,
        result: AttemptResult,
    ) -> Result<()> {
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
                let _ = writeln!(
                    std::io::stderr(),
                    "mpc_phase {} phase={phase:?} status=finished",
                    self.log_context
                );
            }
            self.status = SessionStatus::Completed;
            self.participants.clear();
        }
        Ok(())
    }

    /// Notify every participant that the next protocol phase can begin.
    fn start_phase(&mut self, phase: Phase) -> Result<()> {
        self.status = SessionStatus::Running(phase);
        let _ = writeln!(
            std::io::stderr(),
            "mpc_phase {} phase={phase:?} status=started",
            self.log_context
        );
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
