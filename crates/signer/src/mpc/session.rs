//! Connects CGGMP24 rounds to the coordinator over WebSockets.
//! Authenticates relay envelopes, rejects replays, encrypts private messages with HPKE,
//! and collects peer confirmations.

use crate::socket::{self, Socket, server_message};
use crate::{LocalIdentity, identity::HpkeKem};
use anyhow::{Context, Result, bail, ensure};
use cggmp24::round_based::{Incoming, MessageDestination, MessageType, MpcParty, Outgoing};
use futures_util::{
    sink,
    stream::{self, SplitSink, SplitStream},
};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
};
use protocol::{
    Destination, Envelope, Identity, Manifest, Payload, Phase, ServerMessage,
    SessionAuthentication, SessionPurpose,
};
use rand::rngs::OsRng;
use serde::{Serialize, de::DeserializeOwned};
use std::io;
use tokio_tungstenite::tungstenite::Message;

/// HPKE context label shared by the sender and recipient of a private round message.
const HPKE_INFO: &[u8] = b"mpc-wallet/v1/private-round";

/// Signer connection that adapts WebSocket traffic to CGGMP24 rounds.
pub(crate) struct Session<'a> {
    /// Incoming relay messages and peer result confirmations.
    reader: RelayReader<'a>,
    /// Outgoing signed messages for this signer.
    writer: RelayWriter<'a>,
}

/// Wallet configuration and local credentials used by both socket halves.
pub(crate) struct SessionContext<'a> {
    /// Original wallet manifest with all signers in key generation order.
    manifest: &'a Manifest,
    /// Operation requested by the local signer.
    purpose: SessionPurpose,
    /// Public identities in session order.
    signers: Vec<Identity>,
    /// Digest binding the session to the wallet and any signing context.
    commitment: [u8; 32],
    /// Local signer’s zero-based position among session signers.
    session_index: u16,
    /// Local keys used to sign messages and decrypt private rounds.
    identity: &'a LocalIdentity,
}

impl<'a> SessionContext<'a> {
    /// Derive the signers, commitment, and local position from the same session inputs.
    pub(super) fn new(
        manifest: &'a Manifest,
        purpose: SessionPurpose,
        identity: &'a LocalIdentity,
    ) -> Result<Self> {
        let signers = purpose.signers(manifest)?;
        let commitment = purpose.commitment(manifest.wallet_id)?;
        let session_index = identity.public().index_in(&signers)?;
        Ok(Self {
            manifest,
            purpose,
            signers,
            commitment,
            session_index,
            identity,
        })
    }

    /// Local position among the session signers.
    pub(crate) fn session_index(&self) -> u16 {
        self.session_index
    }

    /// Return the digest used to authenticate envelopes and derive CGGMP24 execution IDs.
    pub(crate) fn commitment(&self) -> [u8; 32] {
        self.commitment
    }
}

/// Authenticates incoming envelopes and decodes round messages for CGGMP24.
struct RelayReader<'a> {
    /// Receive half of the coordinator WebSocket.
    socket: SplitStream<Socket>,
    /// Wallet and signer context used to protect relay messages.
    context: &'a SessionContext<'a>,
    /// Highest sequence seen from each signer. Private traffic can leave gaps.
    sequences: Vec<u64>,
    /// Public key or signature reported by each participant, indexed by session position.
    confirmations: Vec<Option<Vec<u8>>>,
}

/// Protects outgoing round messages and sends them to the coordinator.
struct RelayWriter<'a> {
    /// Send half of the coordinator WebSocket.
    socket: SplitSink<Socket, Message>,
    /// Wallet and signer context used to protect relay messages.
    context: &'a SessionContext<'a>,
    /// Last outgoing envelope sequence, incremented before each send.
    sequence: u64,
}

impl<'a> Session<'a> {
    /// Open a WebSocket and sign the coordinator’s challenge with the session
    /// commitment and signer index.
    pub(crate) async fn connect(url: &str, context: &'a SessionContext<'a>) -> Result<Self> {
        let (writer, reader) = socket::connect(url, |challenge| {
            SessionAuthentication::new(
                context.manifest.clone(),
                context.purpose.clone(),
                context.session_index,
                challenge,
                &context.identity.signing,
            )
        })
        .await?;
        let participant_count = context.signers.len();
        Ok(Self {
            reader: RelayReader {
                socket: reader,
                context,
                sequences: vec![0; participant_count],
                confirmations: vec![None; participant_count],
            },
            writer: RelayWriter {
                socket: writer,
                context,
                sequence: 0,
            },
        })
    }

    /// Requires the next coordinator message to start the requested protocol phase.
    pub(crate) async fn wait_for_phase(&mut self, phase: Phase) -> Result<()> {
        let ServerMessage::Start(actual) = server_message(&mut self.reader.socket).await? else {
            bail!("expected protocol start");
        };
        ensure!(actual == phase, "coordinator started an unexpected phase");
        Ok(())
    }

    /// Adapts the existing socket halves to the typed stream and sink used by CGGMP24.
    pub(crate) fn party<M: Serialize + DeserializeOwned + 'static>(
        &mut self,
        phase: Phase,
    ) -> impl cggmp24::round_based::Mpc<ProtocolMessage = M> + '_ {
        let incoming = stream::unfold(&mut self.reader, move |reader| async move {
            Some((
                reader
                    .receive_round::<M>(phase)
                    .await
                    .map_err(io::Error::other),
                reader,
            ))
        });
        let outgoing = sink::unfold(&mut self.writer, move |writer, message| async move {
            writer
                .send_round(phase, message)
                .await
                .map_err(io::Error::other)?;
            Ok::<_, io::Error>(writer)
        });
        MpcParty::connected((Box::pin(incoming), Box::pin(outgoing)))
    }

    /// Notifies the coordinator that this signer finished auxiliary generation.
    pub(crate) async fn auxiliary_complete(&mut self) -> Result<()> {
        self.writer.send(Payload::AuxiliaryComplete).await
    }

    /// Send the local result and require all peers to confirm the same public key or signature.
    pub(crate) async fn confirm_result(&mut self, phase: Phase, result: &[u8]) -> Result<()> {
        let payload = match phase {
            Phase::Keygen => Payload::Stored {
                public_key: result.to_vec(),
            },
            Phase::Signing => Payload::Signed {
                signature: result.to_vec(),
            },
            Phase::Auxiliary => bail!("unexpected confirmation phase"),
        };
        self.writer.send(payload).await?;
        self.reader.confirmations[usize::from(self.reader.context.session_index)] =
            Some(result.to_vec());
        while self.reader.confirmations.iter().any(Option::is_none) {
            let envelope = self.reader.receive().await?;
            self.reader.record_confirmation(phase, envelope)?;
        }
        ensure!(
            self.reader
                .confirmations
                .iter()
                .all(|confirmation| confirmation.as_deref() == Some(result)),
            "signers reported different results"
        );
        Ok(())
    }
}

impl RelayReader<'_> {
    /// Verifies a relayed peer envelope against the manifest and session commitment, then
    /// checks that its sequence is newer than the last one seen from the sender.
    async fn receive(&mut self) -> Result<Envelope> {
        let ServerMessage::Relay(envelope) = server_message(&mut self.socket).await? else {
            bail!("expected a relayed signer message");
        };
        envelope.verify(&self.context.signers, self.context.commitment)?;
        ensure!(
            envelope.sender != self.context.session_index,
            "unexpected message from self"
        );
        let sequence = &mut self.sequences[usize::from(envelope.sender)];
        ensure!(envelope.sequence > *sequence, "replayed relay message");
        *sequence = envelope.sequence;
        Ok(envelope)
    }

    /// Reads an authenticated message for this phase and decrypts it if addressed to this signer.
    async fn receive_round<M: DeserializeOwned>(&mut self, phase: Phase) -> Result<Incoming<M>> {
        loop {
            let envelope = self.receive().await?;
            let Payload::Round {
                phase: actual,
                destination,
                bytes,
            } = envelope.payload
            else {
                ensure!(
                    phase != Phase::Auxiliary,
                    "unexpected message during auxiliary generation"
                );
                // A peer may report its result while we are still running keygen or signing.
                self.record_confirmation(phase, envelope)?;
                continue;
            };
            ensure!(phase == actual, "received a message for another phase");
            let (bytes, msg_type) = match destination {
                Destination::Broadcast => (bytes, MessageType::Broadcast),
                Destination::Private {
                    recipient,
                    encapsulated_key,
                } => {
                    ensure!(
                        recipient == self.context.session_index,
                        "invalid round message destination"
                    );
                    let encapsulated_key =
                        <HpkeKem as Kem>::EncappedKey::from_bytes(&encapsulated_key)?;
                    let mut receiver = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, HpkeKem>(
                        &OpModeR::Base,
                        &self.context.identity.encryption,
                        &encapsulated_key,
                        HPKE_INFO,
                    )?;
                    (receiver.open(&bytes, b"")?, MessageType::P2P)
                }
            };
            // Combine the per-sender sequence and session index into a unique round message ID.
            let id = envelope
                .sequence
                .checked_mul(self.context.signers.len() as u64)
                .and_then(|id| id.checked_add(u64::from(envelope.sender)))
                .context("round message ID overflow")?;
            return Ok(Incoming {
                id,
                sender: envelope.sender,
                msg_type,
                msg: serde_json::from_slice(&bytes)?,
            });
        }
    }

    /// Record each authenticated peer’s result once for comparison with our local result.
    fn record_confirmation(&mut self, phase: Phase, envelope: Envelope) -> Result<()> {
        let result = match (phase, envelope.payload) {
            (Phase::Keygen, Payload::Stored { public_key }) => public_key,
            (Phase::Signing, Payload::Signed { signature }) => signature,
            _ => bail!("unexpected confirmation"),
        };
        let slot = &mut self.confirmations[usize::from(envelope.sender)];
        ensure!(slot.is_none(), "duplicate confirmation");
        *slot = Some(result);
        Ok(())
    }
}

impl RelayWriter<'_> {
    /// Assigns the next sequence number, signs the payload in a session-bound envelope, and
    /// sends it to the coordinator for relay.
    async fn send(&mut self, payload: Payload) -> Result<()> {
        self.sequence += 1;
        let envelope = Envelope::new(
            self.context.commitment,
            self.context.session_index,
            self.sequence,
            payload,
            &self.context.identity.signing,
        )?;
        socket::write(&mut self.socket, &envelope).await
    }

    /// Encrypts private rounds before signing the envelope. Broadcasts need only the signature.
    async fn send_round<M: Serialize>(&mut self, phase: Phase, message: Outgoing<M>) -> Result<()> {
        let bytes = serde_json::to_vec(&message.msg)?;
        let (destination, bytes) = match message.recipient {
            MessageDestination::AllParties => (Destination::Broadcast, bytes),
            MessageDestination::OneParty(recipient) => {
                let signer = self
                    .context
                    .signers
                    .get(usize::from(recipient))
                    .context("unknown signer")?;
                let public = <HpkeKem as Kem>::PublicKey::from_bytes(&signer.encryption)?;
                let (encapsulated_key, mut sender) =
                    hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, HpkeKem, _>(
                        &OpModeS::Base,
                        &public,
                        HPKE_INFO,
                        &mut OsRng,
                    )?;
                (
                    Destination::Private {
                        recipient,
                        encapsulated_key: encapsulated_key.to_bytes().to_vec(),
                    },
                    sender.seal(&bytes, b"")?,
                )
            }
        };
        self.send(Payload::Round {
            phase,
            destination,
            bytes,
        })
        .await
    }
}
