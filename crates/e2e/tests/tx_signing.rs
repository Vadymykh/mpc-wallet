//! Encodes an EIP-1559 transaction with Alloy and checks that two signers produce
//! a signature that recovers the expected wallet public key and address.

mod common;

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_primitives::{Address, TxKind, U256};
use anyhow::{Context, Result};
use common::{Clients, PASSWORDS};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use protocol::Manifest;
use std::fs;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signs_ethereum_transaction() -> Result<()> {
    let cache = common::cache_path();
    if !cache.exists() {
        let temp = common::staging_dir()?;
        let url = common::coordinator_url().await?;
        let (manifest, [alice, ..]) = common::create(temp.path(), &url).await?;
        common::publish(temp, &manifest, &alice)?;
    }
    let manifest: Manifest = serde_json::from_slice(
        &fs::read(cache.join("manifest.json"))
            .context("reading local/e2e-wallet-v1 (remove this test cache to regenerate)")?,
    )?;
    let public_key = fs::read(cache.join("public-key"))?;
    // Keep nonce markers and any future mutable state isolated per run.
    let temp = tempfile::tempdir()?;
    let share = format!("{}.share.enc", hex::encode(manifest.wallet_id));
    for i in 0..PASSWORDS.len() {
        let dest = temp.path().join(i.to_string());
        fs::create_dir(&dest)?;
        for file in ["identity.enc", &share] {
            fs::copy(cache.join(i.to_string()).join(file), dest.join(file))?;
        }
    }
    let Clients {
        directories,
        identities,
    } = Clients::load(temp.path())?;
    let url = common::coordinator_url().await?;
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
    let nonce = rand::random();
    let request = || signer::SignRequest {
        manifest: &manifest,
        nonce,
        participants: vec![2, 0],
        digest,
    };
    let sign = |i: usize| identities[i].sign(&url, request(), &directories[i], PASSWORDS[i]);
    assert!(sign(1).await.is_err());
    let (a, c) = tokio::try_join!(sign(0), sign(2))?;
    assert_eq!(a, c);
    assert!(sign(0).await.is_err(), "nonce reuse must fail");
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
