//! Encodes an EIP-1559 transaction with Alloy and checks that two signers produce
//! a signature that recovers the expected wallet public key and address.

mod common;

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_primitives::{Address, TxKind, U256};
use anyhow::{Context, Result, bail};
use common::{Clients, TestSigner};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use protocol::{
    Manifest, Prehash, RequestId,
    workflow::{Event, SigningRequest, TransactionState, TransactionStatus},
};
use signer::Client;

/// Alice and Carol sign while Bob is offline, then Bob synchronizes the result.
#[sqlx::test(migrations = false)]
async fn signs_ethereum_transaction(pool: sqlx::PgPool) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let clients = Clients::new(temp.path())?;
    let (stop, signal) = tokio::sync::oneshot::channel();
    let (url, server) = common::start_coordinator(pool.clone(), async move {
        let _ = signal.await;
    })
    .await?;
    let (manifest, [wallet, ..]) = clients.create_wallet(&url).await?;
    stop.send(()).unwrap();
    server.await??;
    let (stop, signal) = tokio::sync::oneshot::channel();
    let (url, server) = common::start_coordinator(pool.clone(), async move {
        let _ = signal.await;
    })
    .await?;
    let transaction = mock_transaction();
    let request = signing_request(&transaction);

    let (alice, carol) = tokio::try_join!(
        clients
            .alice
            .sign(&url, &manifest, &request, ApprovalRole::Propose),
        clients
            .carol
            .sign(&url, &manifest, &request, ApprovalRole::Approve),
    )?;

    assert_eq!(alice, carol);
    verify_signature(&transaction, &wallet.public_key, &alice)?;
    stop.send(()).unwrap();
    server.await??;
    let url = common::coordinator_url(pool).await?;
    clients.bob.verify_snapshot(&url, &manifest, &alice).await
}

/// When the signer submits its approval.
enum ApprovalRole {
    /// Send the first approval after synchronizing.
    Propose,
    /// Wait for the proposed transaction before approving it.
    Approve,
}

impl TestSigner {
    /// Sign the agreed request and compare the local result with the published signature.
    async fn sign(
        &self,
        url: &str,
        manifest: &Manifest,
        request: &SigningRequest,
        role: ApprovalRole,
    ) -> Result<[u8; 65]> {
        let mut client = Client::connect(url, &self.identity).await?;
        let mut approved = false;
        let mut local_signature = None;
        loop {
            match client.next().await? {
                Event::Synced if matches!(role, ApprovalRole::Propose) => {
                    client
                        .approve_transaction(manifest.clone(), request.clone())
                        .await?;
                    approved = true;
                }
                Event::Transaction(transaction) => {
                    assert_eq!(&transaction.request, request);
                    if !approved {
                        client
                            .approve_transaction(manifest.clone(), request.clone())
                            .await?;
                        approved = true;
                    }
                    if let Some(signature) = client
                        .sign_if_authorized(&transaction, &self.directory, self.password)
                        .await?
                    {
                        local_signature = Some((signature, transaction.clone()));
                    }
                    if let TransactionStatus::Signed(signature) = transaction.status {
                        let (local, attempt) =
                            local_signature.context("missing local signature")?;
                        assert_eq!(signature, local);
                        self.verify_local_rejections(&mut client, manifest, &attempt)
                            .await?;
                        return Ok(local);
                    }
                }
                Event::Error(error) => bail!(error),
                _ => {}
            }
        }
    }

    /// Reject a substituted wallet key before reserving a nonce, and reject nonce reuse.
    async fn verify_local_rejections(
        &self,
        client: &mut Client<'_>,
        manifest: &Manifest,
        transaction: &TransactionState,
    ) -> Result<()> {
        // Renew local authorization for each replay of the already signed request.
        let mut mismatched = transaction.clone();
        let TransactionStatus::Signing(signing) = &mut mismatched.status else {
            bail!("missing signing attempt")
        };
        signing.public_key[0] ^= 1;
        for (attempt, reason) in [
            (&mismatched, "signing public key differs"),
            (transaction, "reserving signing attempt"),
        ] {
            client
                .approve_transaction(manifest.clone(), transaction.request.clone())
                .await?;
            let error = client
                .sign_if_authorized(attempt, &self.directory, self.password)
                .await
                .unwrap_err();
            assert!(error.to_string().contains(reason), "{error}");
            assert!(
                matches!(client.next().await?,Event::Error(message) if message.contains("request already started"))
            );
        }
        Ok(())
    }

    /// An offline member receives the wallet and completed request before Synced.
    async fn verify_snapshot(
        &self,
        url: &str,
        manifest: &Manifest,
        signature: &[u8],
    ) -> Result<()> {
        let mut client = Client::connect(url, &self.identity).await?;
        assert!(
            matches!(client.next().await?, Event::WalletUpdated(wallet_state) if &wallet_state.manifest == manifest)
        );
        let Event::Transaction(TransactionState {
            status: TransactionStatus::Signed(bytes),
            ..
        }) = client.next().await?
        else {
            bail!("expected a signed transaction in the snapshot");
        };
        assert_eq!(bytes, signature);
        assert!(matches!(client.next().await?, Event::Synced));
        Ok(())
    }
}

/// Prepare an EIP-1559 transfer with deterministic fields.
fn mock_transaction() -> TxEip1559 {
    TxEip1559 {
        chain_id: 97,
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 2_000_000_000,
        gas_limit: 21000,
        to: TxKind::Call(Address::repeat_byte(0x11)),
        value: U256::from(1),
        ..Default::default()
    }
}

/// Pair the Alloy prehash with the review data shown to participants.
fn signing_request(transaction: &TxEip1559) -> SigningRequest {
    let digest = Prehash(transaction.signature_hash().into());
    let json = serde_json::json!({
        "type": 2,
        "chainId": transaction.chain_id,
        "nonce": transaction.nonce,
        "gas": transaction.gas_limit,
        "value": transaction.value.to_string(),
        "maxFeePerGas": transaction.max_fee_per_gas,
        "maxPriorityFeePerGas": transaction.max_priority_fee_per_gas,
        "to": Address::repeat_byte(0x11).to_string(),
        "data": "0x",
        "accessList": [],
    });
    SigningRequest {
        id: RequestId(rand::random()),
        digest,
        json: json.to_string(),
    }
}

/// Recover the wallet key and address from the canonical Ethereum signature.
fn verify_signature(transaction: &TxEip1559, public_key: &[u8], bytes: &[u8; 65]) -> Result<()> {
    let signature = Signature::from_slice(&bytes[..64])?;
    assert!(signature.normalize_s().is_none());
    assert!(bytes[64] <= 1);
    let key = VerifyingKey::recover_from_prehash(
        transaction.signature_hash().as_slice(),
        &signature,
        RecoveryId::try_from(bytes[64])?,
    )?;
    assert_eq!(key.to_encoded_point(true).as_bytes(), public_key);
    let address = protocol::ethereum_address(public_key)?;
    assert_eq!(
        protocol::ethereum_address(key.to_encoded_point(true).as_bytes())?,
        address
    );

    println!("Wallet address: {address}");
    println!(
        "Signed hash: 0x{}",
        hex::encode(transaction.signature_hash())
    );
    println!("Transaction signature: 0x{}", hex::encode(bytes));
    Ok(())
}
