//! Starts local coordinators and manages the reusable 2-of-3 test wallet fixture.

use anyhow::Result;
use protocol::{Manifest, VERSION};
use signer::{LocalIdentity, Wallet};
use std::{
    fs,
    path::{Path, PathBuf},
};
use tokio::net::TcpListener;

/// Public test passphrases in wallet roster order.
pub const PASSWORDS: [&[u8]; 3] = [
    b"alice test passphrase",
    b"bob test passphrase",
    b"carol test passphrase",
];

/// Start an ephemeral coordinator and return its WebSocket URL.
pub async fn coordinator_url() -> Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("ws://{}/v1/wallets/ws", listener.local_addr()?);
    // Each test owns its runtime, which stops the server when the test ends.
    tokio::spawn(async move { axum::serve(listener, coordinator::app()).await });
    Ok(url)
}

/// Test credentials are public. Never point this at a real signer directory.
pub fn cache_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../local/e2e-wallet-v1")
}

/// Local signer directories and identities for the three test participants.
pub struct Clients {
    /// Local signer directories in wallet roster order.
    pub directories: [PathBuf; 3],
    /// Unlocked identities in the same order as their directories.
    pub identities: Vec<LocalIdentity>,
}

impl Clients {
    /// Unlock the test identities from their numbered directories.
    pub fn load(root: &Path) -> Result<Self> {
        let directories = std::array::from_fn(|i| root.join(i.to_string()));
        let identities = directories
            .iter()
            .zip(PASSWORDS)
            .map(|(directory, password)| LocalIdentity::load(directory, password))
            .collect::<Result<Vec<_>>>()?;

        Ok(Self {
            directories,
            identities,
        })
    }
}

/// Create a fresh 2-of-3 wallet and return each participant’s result in roster order.
pub async fn create(root: &Path, url: &str) -> Result<(Manifest, [Wallet; 3])> {
    let signers = PASSWORDS
        .iter()
        .enumerate()
        .map(|(i, password)| LocalIdentity::initialize(&root.join(i.to_string()), password))
        .collect::<Result<_>>()?;
    let manifest = Manifest {
        version: VERSION,
        wallet_id: rand::random(),
        threshold: 2,
        signers,
    };
    let clients = Clients::load(root)?;
    let create = |i: usize| {
        clients.identities[i].create_wallet(
            url,
            manifest.clone(),
            &clients.directories[i],
            PASSWORDS[i],
        )
    };
    let (alice, bob, carol) = tokio::try_join!(create(0), create(1), create(2))?;

    Ok((manifest, [alice, bob, carol]))
}

/// Stage all files together so another test never observes a partial wallet.
pub fn publish(temp: tempfile::TempDir, manifest: &Manifest, wallet: &Wallet) -> Result<()> {
    let cache = cache_path();
    if cache.exists() {
        return Ok(());
    }
    fs::write(
        temp.path().join("manifest.json"),
        serde_json::to_vec(manifest)?,
    )?;
    fs::write(temp.path().join("public-key"), &wallet.public_key)?;
    match fs::rename(temp.path(), &cache) {
        Err(_) if cache.is_dir() => Ok(()),
        result => Ok(result?),
    }
}

/// Create a temporary directory on the same filesystem as the wallet cache.
pub fn staging_dir() -> Result<tempfile::TempDir> {
    let cache = cache_path();
    let parent = cache.parent().unwrap();
    fs::create_dir_all(parent)?;
    Ok(tempfile::tempdir_in(parent)?)
}
