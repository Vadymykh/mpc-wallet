//! Persistent authenticated control connection and locally authorized MPC attempts.
use crate::{
    LocalIdentity, SignRequest, Wallet,
    transport::{self, Socket},
};
use anyhow::{Context, Result, bail, ensure};
use futures_util::{
    StreamExt,
    stream::{SplitSink, SplitStream},
};
use protocol::{MAX_FRAME, Manifest, ServerMessage, workflow::*};
use std::{collections::HashMap, path::Path};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

/// Local readiness is scoped to one unlocked connection.
pub struct Client<'a> {
    /// Local signing credentials, never sent to the coordinator.
    identity: &'a LocalIdentity,
    /// Separate authenticated connection per scheduled MPC attempt.
    relay: String,
    /// Incoming snapshots and notifications.
    reader: SplitStream<Socket>,
    /// Outgoing signed commands.
    writer: SplitSink<Socket, Message>,
    /// Wallets explicitly approved for creation on this connection.
    creating: HashMap<Id, Manifest>,
    /// Exact requests explicitly approved on this connection.
    approved: HashMap<(Id, Id), (Manifest, Request)>,
}

impl<'a> Client<'a> {
    /// Prove possession of the identity key before receiving joined-wallet state.
    pub async fn connect(url: &str, identity: &'a LocalIdentity) -> Result<Self> {
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_FRAME))
            .max_frame_size(Some(MAX_FRAME));
        let (socket, _) = connect_async_with_config(url, Some(config), false).await?;
        let (mut writer, mut reader) = socket.split();
        let ServerMessage::Challenge(challenge) = transport::read(&mut reader).await? else {
            bail!("missing login challenge");
        };
        transport::write(
            &mut writer,
            &Login::new(identity.public(), challenge, &identity.signing)?,
        )
        .await?;
        Ok(Self {
            identity,
            reader,
            writer,
            relay: format!("{url}/relay"),
            creating: HashMap::new(),
            approved: HashMap::new(),
        })
    }

    /// Receive a snapshot, update or error. Initial snapshots end with Synced.
    pub async fn next(&mut self) -> Result<Event> {
        while let Some(frame) = self.reader.next().await {
            match frame? {
                Message::Binary(bytes) => return Ok(serde_json::from_slice(&bytes)?),
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Close(_) => break,
                _ => bail!("expected binary control frame"),
            }
        }
        bail!("coordinator disconnected")
    }

    /// Inspect without subscribing. Verify the returned configuration before joining.
    pub async fn inspect(&mut self, id: Id) -> Result<()> {
        transport::write(&mut self.writer, &Command::Inspect(id)).await
    }

    /// Authorize only an action for a roster containing this complete public identity.
    fn consent(&self, wallet: &Manifest, request: Option<&Request>) -> Result<Consent> {
        wallet.validate()?;
        let public = self.identity.public();
        let i = wallet
            .signers
            .iter()
            .position(|s| s == &public)
            .context("not a participant")?;
        Consent::new(wallet, request, i as u16, &self.identity.signing)
    }

    /// Initialize or join after verifying the complete roster, threshold and nonce.
    pub async fn join(&mut self, wallet: Manifest, nonce: Id) -> Result<()> {
        ensure!(
            Manifest::derive(wallet.signers.clone(), wallet.threshold, nonce)? == wallet,
            "wallet ID mismatch"
        );
        let consent = self.consent(&wallet, None)?;
        transport::write(
            &mut self.writer,
            &Command::Join {
                wallet: wallet.clone(),
                nonce,
                consent,
            },
        )
        .await?;
        self.creating.insert(wallet.wallet_id, wallet);
        Ok(())
    }

    /// Prepare with the first approval or add an approval to an existing request.
    pub async fn approve(&mut self, wallet: Manifest, request: Request) -> Result<()> {
        request.validate()?;
        let consent = self.consent(&wallet, Some(&request))?;
        let wallet_id = wallet.wallet_id;
        transport::write(
            &mut self.writer,
            &Command::Approve {
                wallet_id,
                request: request.clone(),
                consent,
            },
        )
        .await?;
        self.approved
            .insert((wallet_id, request.id), (wallet, request));
        Ok(())
    }

    /// Verify every creation consent before starting the local key generation protocol.
    pub async fn create(
        &mut self,
        wallet: Manifest,
        joins: &[Consent],
        directory: &Path,
        password: &[u8],
    ) -> Result<Wallet> {
        ensure!(
            self.creating.get(&wallet.wallet_id) == Some(&wallet),
            "creation not authorized"
        );
        for i in 0..wallet.signers.len() {
            joins
                .iter()
                .find(|j| j.signer as usize == i)
                .context("missing join")?
                .verify(&wallet, None)?;
        }
        self.creating.remove(&wallet.wallet_id);
        self.identity
            .create_wallet(&self.relay, wallet, directory, password)
            .await
    }

    /// Ignore notifications for other signers and verify the selected quorum before signing.
    pub async fn sign(
        &mut self,
        tx: &Transaction,
        directory: &Path,
        password: &[u8],
    ) -> Result<Option<[u8; 65]>> {
        let key = (tx.wallet_id, tx.request.id);
        let Some(signing) = &tx.signing else {
            if tx.signature.is_some() {
                self.approved.remove(&key);
            }
            return Ok(None);
        };
        let Some((wallet, request)) = self.approved.get(&key) else {
            return Ok(None);
        };
        ensure!(
            request == &tx.request && request.digest == signing.digest,
            "request changed"
        );
        if !signing
            .roster(wallet)?
            .signers
            .contains(&self.identity.public())
        {
            return Ok(None);
        }
        for &i in &signing.participants {
            tx.approvals
                .iter()
                .find(|a| a.signer == i)
                .context("missing approval")?
                .verify(wallet, Some(request))?;
        }
        let (wallet, _) = self
            .approved
            .remove(&key)
            .context("missing local approval")?;
        let input = SignRequest {
            manifest: &wallet,
            nonce: signing.nonce,
            participants: signing.participants.clone(),
            digest: signing.digest,
        };
        Ok(Some(
            self.identity
                .sign(&self.relay, input, directory, password)
                .await?,
        ))
    }
}
