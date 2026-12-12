//! Tests fresh 2-of-3 wallet creation, encrypted share storage, and wallet ID reuse rejection.

mod common;
use anyhow::Result;
use common::{Clients, PASSWORDS};
use signer::LocalIdentity;
use std::fs;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creates_two_of_three_wallet() -> Result<()> {
    let temp = common::staging_dir()?;
    let url = common::coordinator_url().await?;
    let (manifest, [alice, bob, carol]) = common::create(temp.path(), &url).await?;
    let wallet_id = manifest.wallet_id;
    let Clients {
        directories,
        identities,
    } = Clients::load(temp.path())?;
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

    common::publish(temp, &manifest, &alice)?;
    println!("New wallet address: {}", alice.address);
    Ok(())
}
