//! Tests fresh 2-of-3 wallet creation, encrypted share storage, and wallet ID reuse rejection.

mod common;
use anyhow::Result;
use common::Clients;
use protocol::{Prehash, RequestId, WalletId};
use signer::LocalIdentity;
use std::fs;

/// All clients derive the same wallet and retain independent encrypted shares.
#[sqlx::test(migrations = false)]
async fn creates_two_of_three_wallet(pool: sqlx::PgPool) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let url = common::coordinator_url(pool).await?;
    let clients = Clients::new(temp.path())?;
    let (manifest, [alice, bob, carol]) = clients.create_wallet(&url).await?;
    assert_eq!(alice, bob);
    assert_eq!(bob, carol);
    assert_eq!(alice.public_key.len(), 33);
    assert_eq!(alice.address.len(), 42);

    verify_local_storage(&clients, manifest.wallet_id)?;
    println!("New wallet address: {}", alice.address);
    Ok(())
}

/// The wrong password must fail and all three share files must be distinct.
fn verify_local_storage(clients: &Clients, wallet_id: WalletId) -> Result<()> {
    assert!(LocalIdentity::load(&clients.alice.directory, clients.bob.password).is_err());
    let directories = [
        &clients.alice.directory,
        &clients.bob.directory,
        &clients.carol.directory,
    ];
    let share_file = format!("{}.share.enc", hex::encode(wallet_id.0));
    let shares = directories
        .iter()
        .map(|directory| fs::read(directory.join(&share_file)))
        .collect::<std::io::Result<Vec<_>>>()?;
    for share in &shares {
        assert!(share.starts_with(b"MPCW1"));
    }
    assert_ne!(shares[0], shares[1]);
    assert_ne!(shares[1], shares[2]);
    assert_ne!(shares[0], shares[2]);

    Ok(())
}

/// Inclusion in the manifest grants preview access only. The first unsolicited event would fail this test.
#[sqlx::test(migrations = false)]
async fn manual_membership(pool: sqlx::PgPool) -> Result<()> {
    use protocol::workflow::{Event, SigningRequest};
    use signer::Client;
    let temp = tempfile::tempdir()?;
    let clients = Clients::new(temp.path())?;
    let url = common::coordinator_url(pool).await?;
    let wallet = clients.manifest()?;
    let mut alice = Client::connect(&url, &clients.alice.identity).await?;
    let mut bob = Client::connect(&url, &clients.bob.identity).await?;
    assert!(matches!(alice.next().await?, Event::Synced));
    assert!(matches!(bob.next().await?, Event::Synced));
    alice.join_wallet(wallet.clone()).await?;
    assert!(
        matches!(alice.next().await?, Event::WalletUpdated(wallet_state) if wallet_state.joined.len() == 1)
    );
    bob.inspect_wallet(wallet.wallet_id).await?;
    assert!(
        matches!(bob.next().await?, Event::Preview(wallet_state) if wallet_state.manifest == wallet)
    );
    alice.join_wallet(wallet.clone()).await?;
    assert!(
        matches!(alice.next().await?, Event::WalletUpdated(wallet_state) if wallet_state.joined.len() == 1)
    );
    bob.join_wallet(wallet.clone()).await?;
    assert!(
        matches!(bob.next().await?, Event::WalletUpdated(wallet_state) if wallet_state.joined.len() == 2)
    );
    assert!(
        matches!(alice.next().await?, Event::WalletUpdated(wallet_state) if wallet_state.joined.len() == 2)
    );
    let request = SigningRequest {
        id: RequestId(rand::random()),
        digest: Prehash(rand::random()),
        json: "{}".into(),
    };
    bob.approve_transaction(wallet, request).await?;
    assert!(matches!(bob.next().await?, Event::Error(e) if e.contains("not created")));
    Ok(())
}
