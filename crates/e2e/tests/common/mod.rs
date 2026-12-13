//! Local coordinator and independent signer clients.
use anyhow::{Result, bail};
use protocol::{
    Manifest,
    workflow::{Event, Status},
};
use signer::{Client, LocalIdentity, Wallet};
use std::path::{Path, PathBuf};
use tokio::net::TcpListener;

/// Public test passphrases in client order.
pub const PASSWORDS: [&[u8]; 3] = [
    b"alice test passphrase",
    b"bob test passphrase",
    b"carol test passphrase",
];

/// Start a fresh coordinator for this test.
pub async fn coordinator_url() -> Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("ws://{}/v1/wallets/ws", listener.local_addr()?);
    tokio::spawn(async move { axum::serve(listener, coordinator::app()).await });
    Ok(url)
}

/// Test identity directories and unlocked credentials.
pub struct Clients {
    /// Independent local storage roots.
    pub directories: [PathBuf; 3],
    /// Identities in directory order, independent of canonical roster order.
    pub identities: Vec<LocalIdentity>,
}

impl Clients {
    /// Initialize fresh identities and unlock them for the test.
    pub fn new(root: &Path) -> Result<Self> {
        let directories = std::array::from_fn(|i| root.join(i.to_string()));
        let identities = directories
            .iter()
            .zip(PASSWORDS)
            .map(|(dir, password)| {
                LocalIdentity::initialize(dir, password)?;
                LocalIdentity::load(dir, password)
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            directories,
            identities,
        })
    }

    /// Explicitly join, wait for every participant and run distributed creation.
    pub async fn create(&self, url: &str) -> Result<(Manifest, [Wallet; 3])> {
        let nonce = rand::random();
        let manifest = Manifest::derive(
            self.identities.iter().map(LocalIdentity::public).collect(),
            2,
            nonce,
        )?;
        let create = |i: usize| {
            let wallet = manifest.clone();
            async move {
                let mut client = Client::connect(url, &self.identities[i]).await?;
                assert!(matches!(client.next().await?, Event::Synced));
                client.join(wallet, nonce).await?;
                let mut result = None;
                loop {
                    match client.next().await? {
                        Event::Create(wallet, joins) => {
                            result = Some(
                                client
                                    .create(wallet, &joins, &self.directories[i], PASSWORDS[i])
                                    .await?,
                            )
                        }
                        Event::Group(group) if group.status == Status::Created => {
                            return Ok::<_, anyhow::Error>(result.unwrap());
                        }
                        Event::Error(e) => bail!(e),
                        _ => {}
                    }
                }
            }
        };
        let (alice, bob, carol) = tokio::try_join!(create(0), create(1), create(2))?;
        Ok((manifest, [alice, bob, carol]))
    }
}
