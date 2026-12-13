//! Interactive signer. Private keys and shares remain in the local signer directory.
use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use protocol::{Identity, Manifest, workflow::*};
use signer::{Client, LocalIdentity};
use std::{collections::HashMap, fs, io, path::PathBuf};
use zeroize::Zeroizing;

/// Native signer arguments.
#[derive(Parser)]
struct Cli {
    /// Enrollment or authenticated session.
    #[command(subcommand)]
    command: Action,
}

/// Top-level operations.
#[derive(Subcommand)]
enum Action {
    /// Generate an encrypted identity and print its public keys.
    Init {
        /// Private local storage.
        #[arg(long)]
        directory: PathBuf,
    },
    /// Open an interactive wallet session.
    Connect {
        /// Private local storage.
        #[arg(long)]
        directory: PathBuf,
        /// Control WebSocket endpoint.
        #[arg(long, default_value = "ws://127.0.0.1:8080/v1/wallets/ws")]
        coordinator: String,
    },
}

/// Interactive operations available after authentication.
const HELP: &str = "create THRESHOLD NONCE_HEX|random IDENTITY_FILE...\ninspect WALLET\njoin WALLET\nprepare WALLET DIGEST_HEX JSON_FILE\napprove WALLET REQUEST\nquit";

/// Public inputs previously displayed to the operator.
#[derive(Default)]
struct Review {
    /// Previewed or already joined wallets.
    groups: HashMap<Id, Group>,
    /// Immutable requests by wallet and request ID.
    requests: HashMap<(Id, Id), Request>,
}

/// Parse a 32-byte identifier or transaction digest.
fn id(value: &str) -> Result<Id> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value.strip_prefix("0x").unwrap_or(value), &mut bytes)?;
    Ok(bytes)
}

impl Review {
    /// Require a preview or membership snapshot before acting by wallet ID.
    fn group(&self, value: &str) -> Result<&Group> {
        self.groups.get(&id(value)?).context("inspect wallet first")
    }

    /// Handle one explicit user action.
    async fn command(&self, client: &mut Client<'_>, line: &str) -> Result<()> {
        let args = line.split_whitespace().collect::<Vec<_>>();
        match args.as_slice() {
            ["create", threshold, nonce, files @ ..] => {
                let nonce = if *nonce == "random" {
                    rand::random()
                } else {
                    id(nonce)?
                };
                let signers = files
                    .iter()
                    .map(|file| Ok(serde_json::from_slice::<Identity>(&fs::read(file)?)?))
                    .collect::<Result<_>>()?;
                let wallet = Manifest::derive(signers, threshold.parse()?, nonce)?;
                println!(
                    "Wallet {} nonce {}",
                    hex::encode(wallet.wallet_id),
                    hex::encode(nonce)
                );
                client.join(wallet, nonce).await
            }
            ["inspect", wallet] => client.inspect(id(wallet)?).await,
            ["join", wallet] => {
                let group = self.group(wallet)?;
                client.join(group.wallet.clone(), group.nonce).await
            }
            ["prepare", wallet, digest, file] => {
                let wallet = self.group(wallet)?.wallet.clone();
                let request = Request {
                    id: rand::random(),
                    digest: id(digest)?,
                    json: fs::read_to_string(file)?,
                };
                client.approve(wallet, request).await
            }
            ["approve", wallet, request] => {
                let wallet = self.group(wallet)?.wallet.clone();
                let request = self
                    .requests
                    .get(&(wallet.wallet_id, id(request)?))
                    .context("unknown request")?;
                client.approve(wallet, request.clone()).await
            }
            _ => bail!(HELP),
        }
    }

    /// Display membership and complete public identities for out-of-band verification.
    fn show(&mut self, group: Group) -> Result<()> {
        let wallet = &group.wallet;
        ensure!(
            Manifest::derive(wallet.signers.clone(), wallet.threshold, group.nonce)? == *wallet,
            "invalid wallet ID"
        );
        println!(
            "Wallet {} {:?}, threshold {}, joined {:?}, nonce {}",
            hex::encode(wallet.wallet_id),
            group.status,
            wallet.threshold,
            group.joined,
            hex::encode(group.nonce)
        );
        for (i, signer) in wallet.signers.iter().enumerate() {
            println!("{i} {}", serde_json::to_string(signer)?);
        }
        if let Some(key) = &group.public_key {
            println!("Address {}", protocol::ethereum_address(key)?);
        }
        self.groups.insert(wallet.wallet_id, group);
        Ok(())
    }
}

/// Enroll or run an unlocked signer until the operator disconnects.
#[tokio::main]
async fn main() -> Result<()> {
    let (directory, url) = match Cli::parse().command {
        Action::Init { directory } => {
            let password = Zeroizing::new(rpassword::prompt_password("New local passphrase: ")?);
            let repeated = Zeroizing::new(rpassword::prompt_password("Repeat local passphrase: ")?);
            ensure!(*password == *repeated, "passphrases differ");
            let identity = LocalIdentity::initialize(&directory, password.as_bytes())?;
            println!("{}", serde_json::to_string_pretty(&identity)?);
            return Ok(());
        }
        Action::Connect {
            directory,
            coordinator,
        } => (directory, coordinator),
    };
    let password = Zeroizing::new(rpassword::prompt_password("Local passphrase: ")?);
    let identity = LocalIdentity::load(&directory, password.as_bytes())?;
    let mut client = Client::connect(&url, &identity).await?;
    let mut review = Review::default();
    let (tx, mut lines) = tokio::sync::mpsc::channel(8);
    std::thread::spawn(move || {
        for line in io::stdin().lines().map_while(Result::ok) {
            if tx.blocking_send(line).is_err() {
                break;
            }
        }
    });
    loop {
        tokio::select! {
            line = lines.recv() => {
                let Some(line) = line else {break};
                if line.trim() == "quit" { break; }
                if let Err(e) = review.command(&mut client, &line).await { eprintln!("{e}"); }
            }
            event = client.next() => match event? {
                Event::Synced => println!("Connected. Verify public keys and digests before approving.\n{HELP}"),
                Event::Error(e) => eprintln!("Coordinator error {e:?}"),
                Event::Preview(group) | Event::Group(group) => review.show(group)?,
                Event::Create(wallet, joins) => {
                    println!("Creating wallet {}", hex::encode(wallet.wallet_id));
                    client.create(wallet, &joins, &directory, password.as_bytes()).await?;
                }
                Event::Transaction(tx) => {
                    let r = &tx.request;
                    let key = (tx.wallet_id, r.id);
                    if let Some(reviewed) = review.requests.get(&key) {
                        ensure!(reviewed == r, "transaction changed after review");
                    }
                    println!("Wallet {} request {} approvals {} digest 0x{} unverified JSON {:?}",
                        hex::encode(tx.wallet_id), hex::encode(r.id), tx.approvals.len(), hex::encode(r.digest), r.json);
                    if let Some(signature) = &tx.signature {
                        println!("Coordinator reported signature 0x{}", hex::encode(signature));
                        review.requests.remove(&key);
                    } else {
                        review.requests.insert(key, r.clone());
                    }
                    if let Some(signature) = client.sign(&tx, &directory, password.as_bytes()).await? {
                        println!("Locally verified signature 0x{}", hex::encode(signature));
                    }
                }
            }
        }
    }
    Ok(())
}
