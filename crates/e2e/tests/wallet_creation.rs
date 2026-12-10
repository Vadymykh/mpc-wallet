use anyhow::Result;
use protocol::{Manifest, VERSION};
use rand::{RngCore, rngs::OsRng};
use signer::LocalIdentity;
use std::{fs, path::PathBuf};
use tokio::net::TcpListener;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creates_two_of_three_wallet_over_websockets() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("ws://{}/v1/wallets/ws", listener.local_addr()?);
    let server = tokio::spawn(async move { axum::serve(listener, coordinator::app()).await });

    let temp = tempfile::tempdir()?;
    let directories: Vec<PathBuf> = (0..3)
        .map(|index| temp.path().join(index.to_string()))
        .collect();
    let passwords = [
        b"alice test passphrase".as_slice(),
        b"bob test passphrase",
        b"carol test passphrase",
    ];
    let public_roster = directories
        .iter()
        .zip(passwords)
        .map(|(directory, password)| LocalIdentity::initialize(directory, password))
        .collect::<Result<Vec<_>>>()?;
    let identities = directories
        .iter()
        .zip(passwords)
        .map(|(directory, password)| LocalIdentity::load(directory, password))
        .collect::<Result<Vec<_>>>()?;
    assert!(LocalIdentity::load(&directories[0], passwords[1]).is_err());

    let mut wallet_id = [0; 32];
    OsRng.try_fill_bytes(&mut wallet_id)?;
    let manifest = Manifest {
        version: VERSION,
        wallet_id,
        threshold: 2,
        signers: public_roster,
    };
    let (alice, bob, carol) = tokio::try_join!(
        identities[0].create_wallet(&url, manifest.clone(), &directories[0], passwords[0]),
        identities[1].create_wallet(&url, manifest.clone(), &directories[1], passwords[1]),
        identities[2].create_wallet(&url, manifest.clone(), &directories[2], passwords[2]),
    )?;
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
            .create_wallet(&url, manifest, &directories[0], passwords[0])
            .await
            .is_err()
    );
    server.abort();
    Ok(())
}
