//! Persistent authenticated wallet connection and locally authorized MPC attempts.
use crate::{
    LocalIdentity, PublicWallet, mpc,
    socket::{self, Socket},
};
use anyhow::{Context, Result, ensure};
use futures_util::stream::{SplitSink, SplitStream};
use protocol::{
    Manifest, RequestId, WalletId,
    workflow::{
        Command, Consent, ConsentScope, Event, Login, SigningRequest, TransactionState,
        TransactionStatus,
    },
};
use std::{collections::HashMap, path::Path};
use tokio_tungstenite::tungstenite::Message;

/// Local readiness is scoped to one unlocked connection.
pub struct Client<'a> {
    /// Local signing credentials, never sent to the coordinator.
    identity: &'a LocalIdentity,
    /// Separate authenticated connection per scheduled MPC attempt.
    mpc_url: String,
    /// Incoming snapshots and notifications.
    reader: SplitStream<Socket>,
    /// Outgoing signed commands.
    writer: SplitSink<Socket, Message>,
    /// Wallets explicitly approved for creation on this connection.
    authorized_creations: HashMap<WalletId, Manifest>,
    /// Exact requests explicitly approved on this connection.
    approved_requests: HashMap<(WalletId, RequestId), (Manifest, SigningRequest)>,
}

impl<'a> Client<'a> {
    /// Prove possession of the identity key before receiving joined-wallet state.
    pub async fn connect(url: &str, identity: &'a LocalIdentity) -> Result<Self> {
        let (writer, reader) = socket::connect(url, |challenge| {
            Login::new(identity.public(), challenge, &identity.signing)
        })
        .await?;
        Ok(Self {
            identity,
            reader,
            writer,
            mpc_url: format!("{url}{}", protocol::MPC_ROUTE_SUFFIX),
            authorized_creations: HashMap::new(),
            approved_requests: HashMap::new(),
        })
    }

    /// Receive a snapshot, update or error. Initial snapshots end with Synced.
    pub async fn next(&mut self) -> Result<Event> {
        socket::read(&mut self.reader).await
    }

    /// Inspect without subscribing. Verify the returned configuration before joining.
    pub async fn inspect_wallet(&mut self, wallet_id: WalletId) -> Result<()> {
        socket::write(&mut self.writer, &Command::InspectWallet(wallet_id)).await
    }

    /// Initialize or join after verifying all signers, threshold and nonce.
    pub async fn join_wallet(&mut self, manifest: Manifest, nonce: [u8; 32]) -> Result<()> {
        manifest.verify_derivation(nonce)?;
        let consent = self.sign_consent(&manifest, ConsentScope::JoinWallet)?;
        socket::write(
            &mut self.writer,
            &Command::JoinWallet {
                manifest: manifest.clone(),
                nonce,
                consent,
            },
        )
        .await?;
        self.authorized_creations
            .insert(manifest.wallet_id, manifest);
        Ok(())
    }

    /// Prepare with the first approval or add an approval to an existing request.
    pub async fn approve_transaction(
        &mut self,
        manifest: Manifest,
        request: SigningRequest,
    ) -> Result<()> {
        request.validate()?;
        manifest.validate()?;
        let consent = self.sign_consent(&manifest, ConsentScope::ApproveTransaction(&request))?;
        let wallet_id = manifest.wallet_id;
        socket::write(
            &mut self.writer,
            &Command::ApproveTransaction {
                wallet_id,
                request: request.clone(),
                consent,
            },
        )
        .await?;
        self.approved_requests
            .insert((wallet_id, request.id), (manifest, request));
        Ok(())
    }

    /// Verify every creation consent before starting the local key generation protocol.
    pub async fn create_wallet(
        &mut self,
        manifest: Manifest,
        creation_consents: &[Consent],
        directory: &Path,
        password: &[u8],
    ) -> Result<PublicWallet> {
        ensure!(
            self.authorized_creations.get(&manifest.wallet_id) == Some(&manifest),
            "creation not authorized"
        );
        for wallet_index in 0..manifest.signers.len() {
            creation_consents
                .iter()
                .find(|consent| consent.wallet_index as usize == wallet_index)
                .context("missing join")?
                .verify(&manifest, ConsentScope::JoinWallet)?;
        }
        self.authorized_creations.remove(&manifest.wallet_id);
        mpc::create_wallet(self.identity, &self.mpc_url, manifest, directory, password).await
    }

    /// Ignore notifications for other signers and verify the selected quorum before signing.
    pub async fn sign_if_authorized(
        &mut self,
        transaction: &TransactionState,
        directory: &Path,
        password: &[u8],
    ) -> Result<Option<[u8; 65]>> {
        let request_key = (transaction.wallet_id, transaction.request.id);
        let signing = match &transaction.status {
            TransactionStatus::Pending => return Ok(None),
            TransactionStatus::Signing(signing) => signing,
            TransactionStatus::Signed(_) => {
                self.approved_requests.remove(&request_key);
                return Ok(None);
            }
        };
        let Some((manifest, request)) = self.approved_requests.get(&request_key) else {
            return Ok(None);
        };
        ensure!(
            request == &transaction.request && request.digest == signing.digest,
            "request changed"
        );
        if !signing.signers(manifest)?.contains(&self.identity.public()) {
            return Ok(None);
        }
        for &wallet_index in &signing.wallet_indices {
            transaction
                .approvals
                .iter()
                .find(|approval| approval.wallet_index == wallet_index)
                .context("missing approval")?
                .verify(manifest, ConsentScope::ApproveTransaction(request))?;
        }
        let (manifest, _) = self
            .approved_requests
            .remove(&request_key)
            .context("missing local approval")?;
        Ok(Some(
            mpc::sign(
                self.identity,
                &self.mpc_url,
                &manifest,
                signing,
                directory,
                password,
            )
            .await?,
        ))
    }

    /// Authorize only an action for a wallet containing this complete public identity.
    fn sign_consent(&self, manifest: &Manifest, scope: ConsentScope<'_>) -> Result<Consent> {
        let wallet_index = self.identity.public().index_in(&manifest.signers)?;
        Consent::new(manifest, scope, wallet_index, &self.identity.signing)
    }
}
