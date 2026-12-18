//! Local coordinator and independent signer clients.
use anyhow::{Context, Result, bail};
use protocol::{
    Manifest,
    workflow::{Event, WalletState, WalletStatus},
};
use signer::{Client, LocalIdentity, PublicWallet};
use std::path::{Path, PathBuf};
use tokio::net::TcpListener;

/// Start a fresh coordinator for this test.
pub async fn coordinator_url(pool: sqlx::PgPool) -> Result<String> {
    let (url, _task) = start_coordinator(pool, std::future::pending()).await?;
    Ok(url)
}

/// Serve until the test requests shutdown and drain before restarting.
pub async fn start_coordinator(
    pool: sqlx::PgPool,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(String, tokio::task::JoinHandle<std::io::Result<()>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("ws://{}{}", listener.local_addr()?, protocol::WALLET_ROUTE);
    let database = coordinator::database::PostgresDatabase::from_pool(pool).await?;
    let app = coordinator::Coordinator::start(std::sync::Arc::new(database)).await?;
    Ok((url, tokio::spawn(app.serve(listener, shutdown))))
}

/// Independent participants in a two-of-three test wallet.
pub struct Clients {
    /// Proposes the transaction.
    pub alice: TestSigner,
    /// Stays offline during signing.
    pub bob: TestSigner,
    /// Approves Alice's transaction.
    pub carol: TestSigner,
}

/// An unlocked test identity and its private storage.
pub struct TestSigner {
    /// Local encrypted files for this signer only.
    pub directory: PathBuf,
    /// Credentials used to authenticate the client.
    pub identity: LocalIdentity,
    /// Public test fixture used to unlock local files.
    pub password: &'static [u8],
}

impl Clients {
    /// Give each participant a separate directory and test passphrase.
    pub fn new(root: &Path) -> Result<Self> {
        Ok(Self {
            alice: TestSigner::new(root.join("alice"), b"alice test passphrase")?,
            bob: TestSigner::new(root.join("bob"), b"bob test passphrase")?,
            carol: TestSigner::new(root.join("carol"), b"carol test passphrase")?,
        })
    }

    /// Run all three participants concurrently and retain their individual results.
    pub async fn create_wallet(&self, url: &str) -> Result<(Manifest, [PublicWallet; 3])> {
        let manifest = self.manifest()?;
        let (alice, bob, carol) = tokio::try_join!(
            self.alice.create_wallet(url, &manifest),
            self.bob.create_wallet(url, &manifest),
            self.carol.create_wallet(url, &manifest)
        )?;
        Ok((manifest, [alice, bob, carol]))
    }

    /// Derive the same canonical manifest for all three clients.
    pub fn manifest(&self) -> Result<Manifest> {
        let signers = [&self.alice, &self.bob, &self.carol]
            .into_iter()
            .map(|signer| signer.identity.public())
            .collect();
        Manifest::derive(signers, 2, rand::random())
    }
}

impl TestSigner {
    /// Initialize a new identity and reload it from encrypted storage.
    fn new(directory: PathBuf, password: &'static [u8]) -> Result<Self> {
        LocalIdentity::initialize(&directory, password)?;
        let identity = LocalIdentity::load(&directory, password)?;
        Ok(Self {
            directory,
            identity,
            password,
        })
    }

    /// Join explicitly and wait for both local creation and coordinator confirmation.
    async fn create_wallet(&self, url: &str, manifest: &Manifest) -> Result<PublicWallet> {
        let mut client = Client::connect(url, &self.identity).await?;
        assert!(matches!(client.next().await?, Event::Synced));
        client.join_wallet(manifest.clone()).await?;
        let mut result = None;
        loop {
            match client.next().await? {
                Event::Create(manifest, creation_consents) => {
                    result = Some(
                        client
                            .create_wallet(
                                manifest.clone(),
                                &creation_consents,
                                &self.directory,
                                self.password,
                            )
                            .await?,
                    );
                    // A fresh local authorization still cannot reuse the reserved wallet ID.
                    client.join_wallet(manifest.clone()).await?;
                    let error = client
                        .create_wallet(manifest, &creation_consents, &self.directory, self.password)
                        .await
                        .unwrap_err();
                    assert!(error.to_string().contains("reserving wallet attempt"));
                }
                Event::WalletUpdated(WalletState {
                    status: WalletStatus::Created { public_key },
                    ..
                }) => {
                    let wallet = result.context("coordinator confirmed before local creation")?;
                    assert_eq!(public_key, wallet.public_key);
                    return Ok(wallet);
                }
                Event::Error(error) => bail!(error),
                _ => {}
            }
        }
    }
}
