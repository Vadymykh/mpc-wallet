use crate::{Encryption, LocalIdentity};
use anyhow::{Context, Result, bail, ensure};
use cggmp24::round_based::{Incoming, MessageDestination, MessageType, MpcParty, Outgoing};
use futures_util::{
    SinkExt, StreamExt, sink,
    stream::{self, SplitSink, SplitStream},
};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
};
use protocol::{Envelope, Join, MAX_FRAME, Manifest, Payload, Phase, ServerMessage};
use rand::rngs::OsRng;
use serde::{Serialize, de::DeserializeOwned};
use std::io;
use tokio::net::TcpStream;
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
const HPKE_INFO: &[u8] = b"mpc-wallet/v1/private-round";

/// Signer connection that adapts WebSocket traffic to CGGMP24 rounds.
pub(crate) struct Session<'a> {
    /// Incoming relay messages and peer storage confirmations.
    reader: Reader<'a>,
    /// Outgoing signed messages for this signer.
    writer: Writer<'a>,
}

/// Wallet configuration and local credentials used by both socket halves.
struct PeerContext<'a> {
    /// Agreed signer roster used to verify senders and look up recipient keys.
    manifest: &'a Manifest,
    /// Manifest hash used to bind envelopes to this wallet attempt.
    commitment: [u8; 32],
    /// Local signer position in the roster.
    index: u16,
    /// Local keys for signing envelopes and decrypting private rounds.
    identity: &'a LocalIdentity,
}

/// Authenticates incoming envelopes and decodes round messages for CGGMP24.
struct Reader<'a> {
    /// Receive half of the coordinator WebSocket.
    socket: SplitStream<Socket>,
    /// Wallet and signer context used to protect relay messages.
    peer: PeerContext<'a>,
    /// Highest sequence seen from each roster member. Private traffic can leave gaps.
    sequences: Vec<u64>,
    /// Reported wallet public key for each signer that has confirmed local storage.
    confirmations: Vec<Option<Vec<u8>>>,
}

/// Protects outgoing round messages and sends them to the coordinator.
struct Writer<'a> {
    /// Send half of the coordinator WebSocket.
    socket: SplitSink<Socket, Message>,
    /// Wallet and signer context used to protect relay messages.
    peer: PeerContext<'a>,
    /// Last outgoing envelope sequence, incremented before each send.
    sequence: u64,
}

impl<'a> Session<'a> {
    /// Opens a WebSocket and sends a signed join in response to the coordinator's
    /// challenge, binding the join to this manifest and signer index.
    pub(crate) async fn connect(
        url: &str,
        manifest: &'a Manifest,
        signing: Option<(Manifest, protocol::Signing)>,
        commitment: [u8; 32],
        index: u16,
        identity: &'a LocalIdentity,
    ) -> Result<Self> {
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_FRAME))
            .max_frame_size(Some(MAX_FRAME));
        let (socket, _) = connect_async_with_config(url, Some(config), false).await?;
        let (mut writer, mut reader) = socket.split();
        let ServerMessage::Challenge(challenge) = read(&mut reader).await? else {
            bail!("expected coordinator challenge");
        };
        let (wallet, context) = match signing {
            Some((wallet, context)) => (wallet, Some(context)),
            None => (manifest.clone(), None),
        };
        let join = Join::new(wallet, context, index, challenge, &identity.signing)?;
        write(&mut writer, &join).await?;

        let peer = || PeerContext {
            manifest,
            commitment,
            index,
            identity,
        };
        Ok(Self {
            reader: Reader {
                socket: reader,
                peer: peer(),
                sequences: vec![0; manifest.signers.len()],
                confirmations: vec![None; manifest.signers.len()],
            },
            writer: Writer {
                socket: writer,
                peer: peer(),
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
        envelope.verify(self.peer.manifest, self.peer.commitment)?;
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
                recipient,
                encapsulated_key,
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
            let (bytes, msg_type) = match (recipient, encapsulated_key) {
                (None, None) => (bytes, MessageType::Broadcast),
                (Some(recipient), Some(encapsulated_key)) if recipient == self.peer.index => {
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
                _ => bail!("invalid round message destination"),
            };
            // Combine the per-sender sequence and roster index into a unique round message ID.
            let id = envelope
                .sequence
                .checked_mul(self.peer.manifest.signers.len() as u64)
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
        let (recipient, encapsulated_key, bytes) = match message.recipient {
            MessageDestination::AllParties => (None, None, bytes),
            MessageDestination::OneParty(recipient) => {
                let public = &self.peer.manifest.signer(recipient)?.encryption;
                let public = <Encryption as Kem>::PublicKey::from_bytes(public)?;
                let (enc, mut context) =
                    hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, Encryption, _>(
                        &OpModeS::Base,
                        &public,
                        HPKE_INFO,
                        &mut OsRng,
                    )?;
                (
                    Some(recipient),
                    Some(enc.to_bytes().to_vec()),
                    context.seal(&bytes, b"")?,
                )
            }
        };
        self.send(Payload::Round {
            phase,
            recipient,
            encapsulated_key,
            bytes,
        })
        .await
    }
}

/// Serializes a protocol message as JSON and sends it in a size-checked binary frame.
async fn write(socket: &mut SplitSink<Socket, Message>, message: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(message)?;
    ensure!(bytes.len() <= MAX_FRAME, "outgoing frame too large");
    socket.send(Message::Binary(bytes.into())).await?;
    Ok(())
}

/// Skips ping and pong frames and decodes the next binary frame as a coordinator message.
/// Surfaces coordinator errors and disconnects to the caller.
async fn read(socket: &mut SplitStream<Socket>) -> Result<ServerMessage> {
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
