//! Tests fresh 2-of-3 wallet creation, encrypted share storage, and wallet ID reuse rejection.

mod common;
use anyhow::Result;
use common::{Clients, PASSWORDS};
use signer::LocalIdentity;
use std::fs;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creates_two_of_three_wallet() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let url = common::coordinator_url().await?;
    let clients = Clients::new(temp.path())?;
    let (manifest, [alice, bob, carol]) = clients.create(&url).await?;
    let wallet_id = manifest.wallet_id;
    let Clients {
        directories,
        identities,
    } = clients;
    assert!(LocalIdentity::load(&directories[0], PASSWORDS[1]).is_err());

    assert_eq!(alice, bob);
    assert_eq!(bob, carol);
    assert_eq!(alice.public_key.len(), 33);
    assert_eq!(alice.address.len(), 42);

    let share_file = format!("{}.share.enc", hex::encode(wallet_id));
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

    assert!(
        identities[0]
            .create_wallet(&url, manifest.clone(), &directories[0], PASSWORDS[0])
            .await
            .is_err()
    );

    println!("New wallet address: {}", alice.address);
    Ok(())
}

/// A roster entry grants preview access only. The first unsolicited event would fail this test.
#[tokio::test]
async fn manual_membership() -> Result<()> {
    use protocol::{
        Manifest,
        workflow::{Event, Request},
    };
    use signer::Client;
    let temp = tempfile::tempdir()?;
    let clients = Clients::new(temp.path())?;
    let url = common::coordinator_url().await?;
    let nonce = rand::random();
    let wallet = Manifest::derive(
        clients
            .identities
            .iter()
            .map(LocalIdentity::public)
            .collect(),
        2,
        nonce,
    )?;
    let mut a = Client::connect(&url, &clients.identities[0]).await?;
    let mut b = Client::connect(&url, &clients.identities[1]).await?;
    assert!(matches!(a.next().await?, Event::Synced));
    assert!(matches!(b.next().await?, Event::Synced));
    a.join(wallet.clone(), nonce).await?;
    assert!(matches!(a.next().await?, Event::Group(g) if g.joined.len()==1));
    b.inspect(wallet.wallet_id).await?;
    assert!(matches!(b.next().await?, Event::Preview(g) if g.wallet == wallet));
    a.join(wallet.clone(), nonce).await?;
    assert!(matches!(a.next().await?, Event::Group(g) if g.joined.len()==1));
    b.join(wallet.clone(), nonce).await?;
    assert!(matches!(b.next().await?, Event::Group(g) if g.joined.len()==2));
    assert!(matches!(a.next().await?, Event::Group(g) if g.joined.len()==2));
    let request = Request {
        id: rand::random(),
        digest: rand::random(),
        json: "{}".into(),
    };
    b.approve(wallet, request).await?;
    assert!(matches!(b.next().await?, Event::Error(e) if e.contains("not created")));
    Ok(())
}
