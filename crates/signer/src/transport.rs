//! Connects CGGMP24 rounds to the coordinator over WebSockets.
//! Authenticates relay envelopes, rejects replays, encrypts private messages with HPKE,
//! and collects peer confirmations.

use crate::{LocalIdentity, identity::Encryption};
use anyhow::{Context, Result, bail, ensure};
use cggmp24::round_based::{Incoming, MessageDestination, MessageType, MpcParty, Outgoing};
use futures_util::{
    SinkExt, StreamExt, sink,
    stream::{self, SplitSink, SplitStream},
};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
};
use protocol::{
    Destination, Envelope, Join, MAX_FRAME, Manifest, Payload, Phase, ServerMessage, Signing,
};
use rand::rngs::OsRng;
use serde::{Serialize, de::DeserializeOwned};
use std::io;
use tokio::net::TcpStream;
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

/// WebSocket connection to the coordinator over plain TCP or TLS.
pub(crate) type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// HPKE context label shared by the sender and recipient of a private round message.
const HPKE_INFO: &[u8] = b"mpc-wallet/v1/private-round";

/// Signer connection that adapts WebSocket traffic to CGGMP24 rounds.
pub(crate) struct Session<'a> {
    /// Incoming relay messages and peer result confirmations.
    reader: Reader<'a>,
    /// Outgoing signed messages for this signer.
    writer: Writer<'a>,
}

/// Wallet configuration and local credentials used by both socket halves.
pub(crate) struct SessionConfig<'a> {
    /// Original wallet manifest with all signers in key generation order.
    wallet: &'a Manifest,
    /// Public signing request, absent during wallet creation.
    signing: Option<&'a Signing>,
    /// All wallet signers during creation or the selected signers in request order during signing.
    roster: Manifest,
    /// Digest binding the session to the wallet and any signing request.
    commitment: [u8; 32],
    /// Local signer’s zero-based position in the active roster.
    index: u16,
    /// Local keys used to sign messages and decrypt private rounds.
    identity: &'a LocalIdentity,
}

impl<'a> SessionConfig<'a> {
    /// Validate the wallet manifest and locate the local signer in the full roster.
    pub(crate) fn creation(wallet: &'a Manifest, identity: &'a LocalIdentity) -> Result<Self> {
        wallet.validate()?;
        Self::new(wallet, None, identity)
    }

    /// Validate the selected participants and reject requests that exclude the local signer.
    pub(crate) fn signing(
        wallet: &'a Manifest,
        signing: &'a Signing,
        identity: &'a LocalIdentity,
    ) -> Result<Self> {
        Self::new(wallet, Some(signing), identity)
    }

    /// Derive the roster, commitment, and local position from the same session inputs.
    fn new(
        wallet: &'a Manifest,
        signing: Option<&'a Signing>,
        identity: &'a LocalIdentity,
    ) -> Result<Self> {
        let (roster, commitment) = match signing {
            Some(request) => (request.roster(wallet)?, request.commitment(wallet)?),
            None => (wallet.clone(), wallet.commitment()?),
        };
        let public = identity.public();
        let index = roster
            .signers
            .iter()
            .position(|signer| signer == &public)
            .context("local identity is absent from the session roster")?
            as u16;
        Ok(Self {
            wallet,
            signing,
            roster,
            commitment,
            index,
            identity,
        })
    }

    /// Position in the active roster, which follows participant order during signing.
    pub(crate) fn index(&self) -> u16 {
        self.index
    }

    /// Return the digest used to authenticate envelopes and derive CGGMP24 execution IDs.
    pub(crate) fn commitment(&self) -> [u8; 32] {
        self.commitment
    }
}

/// Authenticates incoming envelopes and decodes round messages for CGGMP24.
struct Reader<'a> {
    /// Receive half of the coordinator WebSocket.
    socket: SplitStream<Socket>,
    /// Wallet and signer context used to protect relay messages.
    peer: &'a SessionConfig<'a>,
    /// Highest sequence seen from each roster member. Private traffic can leave gaps.
    sequences: Vec<u64>,
    /// Public key or signature reported by each participant, indexed by session position.
    confirmations: Vec<Option<Vec<u8>>>,
}

/// Protects outgoing round messages and sends them to the coordinator.
struct Writer<'a> {
    /// Send half of the coordinator WebSocket.
    socket: SplitSink<Socket, Message>,
    /// Wallet and signer context used to protect relay messages.
    peer: &'a SessionConfig<'a>,
    /// Last outgoing envelope sequence, incremented before each send.
    sequence: u64,
}

impl<'a> Session<'a> {
    /// Opens a WebSocket and sends a signed join in response to the coordinator's
    /// challenge, binding the join to this manifest and signer index.
    pub(crate) async fn connect(url: &str, peer: &'a SessionConfig<'a>) -> Result<Self> {
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_FRAME))
            .max_frame_size(Some(MAX_FRAME));
        let (socket, _) = connect_async_with_config(url, Some(config), false).await?;
        let (mut writer, mut reader) = socket.split();
        let ServerMessage::Challenge(challenge) = read(&mut reader).await? else {
            bail!("expected coordinator challenge");
        };
        let join = Join::new(
            peer.wallet.clone(),
            peer.signing.cloned(),
            peer.index,
            challenge,
            &peer.identity.signing,
        )?;
        write(&mut writer, &join).await?;
        let count = peer.roster.signers.len();
        Ok(Self {
            reader: Reader {
                socket: reader,
                peer,
                sequences: vec![0; count],
                confirmations: vec![None; count],
            },
            writer: Writer {
                socket: writer,
                peer,
                sequence: 0,
            },
        })
    }

    /// Requires the next coordinator message to start the requested protocol phase.
    pub(crate) async fn wait_for(&mut self, phase: Phase) -> Result<()> {
        let ServerMessage::Start(actual) = read(&mut self.reader.socket).await? else {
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
                reader.round::<M>(phase).await.map_err(io::Error::other),
                reader,
            ))
        });
        let outgoing = sink::unfold(&mut self.writer, move |writer, message| async move {
            writer
                .round(phase, message)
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

    /// Sends the local receipt and verifies that every signer reports the same public key.
    pub(crate) async fn confirm(&mut self, phase: Phase, result: &[u8]) -> Result<()> {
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
        self.reader.confirmations[usize::from(self.reader.peer.index)] = Some(result.to_vec());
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

impl Reader<'_> {
    /// Verifies a relayed peer envelope against the manifest and session commitment, then
    /// checks that its sequence is newer than the last one seen from the sender.
    async fn receive(&mut self) -> Result<Envelope> {
        let ServerMessage::Relay(envelope) = read(&mut self.socket).await? else {
            bail!("expected a relayed signer message");
        };
        envelope.verify(&self.peer.roster, self.peer.commitment)?;
        ensure!(
            envelope.sender != self.peer.index,
            "unexpected message from self"
        );
        let sequence = &mut self.sequences[usize::from(envelope.sender)];
        ensure!(envelope.sequence > *sequence, "replayed relay message");
        *sequence = envelope.sequence;
        Ok(envelope)
    }

    /// Reads an authenticated message for this phase and decrypts it if addressed to this signer.
    async fn round<M: DeserializeOwned>(&mut self, phase: Phase) -> Result<Incoming<M>> {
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
                // A peer can finish and send its receipt while this signer is still in keygen.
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
                        recipient == self.peer.index,
                        "invalid round message destination"
                    );
                    let enc = <Encryption as Kem>::EncappedKey::from_bytes(&encapsulated_key)?;
                    let mut receiver =
                        hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, Encryption>(
                            &OpModeR::Base,
                            &self.peer.identity.encryption,
                            &enc,
                            HPKE_INFO,
                        )?;
                    (receiver.open(&bytes, b"")?, MessageType::P2P)
                }
            };
            // Combine the per-sender sequence and roster index into a unique round message ID.
            let id = envelope
                .sequence
                .checked_mul(self.peer.roster.signers.len() as u64)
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

    /// Records the public key from a verified storage receipt and rejects duplicate receipts.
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

impl Writer<'_> {
    /// Assigns the next sequence number, signs the payload in a session-bound envelope, and
    /// sends it to the coordinator for relay.
    async fn send(&mut self, payload: Payload) -> Result<()> {
        self.sequence += 1;
        let envelope = Envelope::new(
            self.peer.commitment,
            self.peer.index,
            self.sequence,
            payload,
            &self.peer.identity.signing,
        )?;
        write(&mut self.socket, &envelope).await
    }

    /// Encrypts private rounds before signing the envelope. Broadcasts need only the signature.
    async fn round<M: Serialize>(&mut self, phase: Phase, message: Outgoing<M>) -> Result<()> {
        let bytes = serde_json::to_vec(&message.msg)?;
        let (destination, bytes) = match message.recipient {
            MessageDestination::AllParties => (Destination::Broadcast, bytes),
            MessageDestination::OneParty(recipient) => {
                let public = &self.peer.roster.signer(recipient)?.encryption;
                let public = <Encryption as Kem>::PublicKey::from_bytes(public)?;
                let (enc, mut context) =
                    hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, Encryption, _>(
                        &OpModeS::Base,
                        &public,
                        HPKE_INFO,
                        &mut OsRng,
                    )?;
                (
                    Destination::Private {
                        recipient,
                        encapsulated_key: enc.to_bytes().to_vec(),
                    },
                    context.seal(&bytes, b"")?,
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

/// Serializes a protocol message as JSON and sends it in a size-checked binary frame.
pub(crate) async fn write(
    socket: &mut SplitSink<Socket, Message>,
    message: &impl Serialize,
) -> Result<()> {
    let bytes = serde_json::to_vec(message)?;
    ensure!(bytes.len() <= MAX_FRAME, "outgoing frame too large");
    socket.send(Message::Binary(bytes.into())).await?;
    Ok(())
}

/// Skips ping and pong frames and decodes the next binary frame as a coordinator message.
/// Surfaces coordinator errors and disconnects to the caller.
pub(crate) async fn read(socket: &mut SplitStream<Socket>) -> Result<ServerMessage> {
    while let Some(message) = socket.next().await {
        match message? {
            Message::Binary(bytes) => match serde_json::from_slice(&bytes)? {
                ServerMessage::Error(message) => bail!("coordinator: {message}"),
                message => return Ok(message),
            },
            Message::Ping(_) | Message::Pong(_) => {}
            Message::Close(_) => break,
            _ => bail!("expected a binary protocol frame"),
        }
    }
    bail!("coordinator disconnected")
}
