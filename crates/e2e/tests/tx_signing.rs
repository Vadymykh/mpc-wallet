//! Encodes an EIP-1559 transaction with Alloy and checks that two signers produce
//! a signature that recovers the expected wallet public key and address.

mod common;

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_primitives::{Address, TxKind, U256};
use anyhow::{Result, bail};
use common::{Clients, PASSWORDS};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use protocol::workflow::{Event, Request};
use signer::Client;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signs_ethereum_transaction() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let clients = Clients::new(temp.path())?;
    let url = common::coordinator_url().await?;
    let (manifest, [alice, ..]) = clients.create(&url).await?;
    let public_key = alice.public_key;
    let Clients {
        directories,
        identities,
    } = clients;
    let tx = TxEip1559 {
        chain_id: 97,
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 2_000_000_000,
        gas_limit: 21000,
        to: TxKind::Call(Address::repeat_byte(0x11)),
        value: U256::from(1),
        ..Default::default()
    };
    let digest = tx.signature_hash().into();
    let json = serde_json::json!({
        "type": 2,
        "chainId": tx.chain_id,
        "nonce": tx.nonce,
        "gas": tx.gas_limit,
        "value": tx.value.to_string(),
        "maxFeePerGas": tx.max_fee_per_gas,
        "maxPriorityFeePerGas": tx.max_priority_fee_per_gas,
        "to": Address::repeat_byte(0x11).to_string(),
        "data": "0x",
        "accessList": [],
    });
    let request = Request {
        id: rand::random(),
        digest,
        json: json.to_string(),
    };
    let sign = |i: usize| {
        let wallet = manifest.clone();
        let request = request.clone();
        let url = &url;
        let identity = &identities[i];
        let directory = &directories[i];
        async move {
            let mut client = Client::connect(url, identity).await?;
            let mut approved = false;
            let mut result = None;
            loop {
                match client.next().await? {
                    Event::Synced if i == 0 => {
                        client.approve(wallet.clone(), request.clone()).await?;
                        approved = true;
                    }
                    Event::Transaction(tx) => {
                        assert_eq!(tx.request, request);
                        if !approved {
                            client.approve(wallet.clone(), request.clone()).await?;
                            approved = true;
                        }
                        if let Some(signature) = client.sign(&tx, directory, PASSWORDS[i]).await? {
                            let attempt = tx.signing.as_ref().unwrap();
                            let repeated = signer::SignRequest {
                                manifest: &wallet,
                                nonce: attempt.nonce,
                                participants: attempt.participants.clone(),
                                digest,
                            };
                            let err = identity
                                .sign(url, repeated, directory, PASSWORDS[i])
                                .await
                                .unwrap_err();
                            assert!(err.to_string().contains("reserving signing attempt"));
                            result = Some(signature);
                        }
                        if let Some(signature) = tx.signature {
                            let local = result.unwrap();
                            assert_eq!(signature, local);
                            return Ok::<_, anyhow::Error>(local);
                        }
                    }
                    Event::Error(e) => bail!(e),
                    _ => {}
                }
            }
        }
    };
    let (a, c) = tokio::try_join!(sign(0), sign(2))?;
    assert_eq!(a, c);
    // The third client was offline during signing and learns the result on reconnect.
    let mut bob = Client::connect(&url, &identities[1]).await?;
    assert!(matches!(bob.next().await?, Event::Group(group) if group.wallet == manifest));
    assert!(
        matches!(bob.next().await?, Event::Transaction(tx) if tx.signature.as_deref() == Some(a.as_slice()))
    );
    assert!(matches!(bob.next().await?, Event::Synced));
    let signature = Signature::from_slice(&a[..64])?;
    assert!(signature.normalize_s().is_none());
    assert!(a[64] <= 1);
    let key = VerifyingKey::recover_from_prehash(
        tx.signature_hash().as_slice(),
        &signature,
        RecoveryId::try_from(a[64])?,
    )?;
    assert_eq!(key.to_encoded_point(true).as_bytes(), public_key);
    let address = protocol::ethereum_address(&public_key)?;
    assert_eq!(
        protocol::ethereum_address(key.to_encoded_point(true).as_bytes())?,
        address
    );

    println!("Wallet address: {address}");
    println!("Signed hash: 0x{}", hex::encode(digest));
    println!("Transaction signature: 0x{}", hex::encode(a));
    Ok(())
}
