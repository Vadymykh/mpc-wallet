use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use protocol::{Identity, Manifest, VERSION};
use rand::{RngCore, rngs::OsRng};
use signer::LocalIdentity;
use std::{fs::File, path::PathBuf};
use zeroize::Zeroizing;

/// Top-level arguments for the native signer client.
#[derive(Parser)]
#[command(about = "Client-side MPC wallet signer")]
struct Cli {
    /// Operation to perform.
    #[command(subcommand)]
    command: Command,
}

/// Operations available in the native signer client.
#[derive(Subcommand)]
enum Command {
    /// Initialize a signer and print its public identity as JSON.
    Init {
        /// Directory for the signer’s encrypted local files.
        #[arg(long)]
        directory: PathBuf,
    },
    /// Generate a new wallet manifest from verified signer public identity files.
    Manifest {
        /// Number of signers required for a wallet signature.
        #[arg(long)]
        threshold: u16,
        /// Verified public identity files in key generation order.
        #[arg(required = true)]
        identities: Vec<PathBuf>,
    },
    /// Participate in wallet creation using an agreed manifest.
    Create {
        /// Directory for the signer’s encrypted local files.
        #[arg(long)]
        directory: PathBuf,
        /// Path to the agreed wallet manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// Coordinator WebSocket URL (ws:// or wss://) for wallet creation.
        #[arg(long, default_value = "ws://127.0.0.1:8080/v1/wallets/ws")]
        coordinator: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Init { directory } => {
            let password = Zeroizing::new(rpassword::prompt_password("New local passphrase: ")?);
            let repeated = Zeroizing::new(rpassword::prompt_password("Repeat local passphrase: ")?);
            ensure!(*password == *repeated, "passphrases differ");
            let identity = LocalIdentity::initialize(&directory, password.as_bytes())?;
            println!("{}", serde_json::to_string_pretty(&identity)?);
        }
        Command::Manifest {
            threshold,
            identities,
        } => {
            let signers = identities
                .iter()
                .map(|path| {
                    let file =
                        File::open(path).with_context(|| format!("opening {}", path.display()))?;
                    serde_json::from_reader::<_, Identity>(file)
                        .with_context(|| format!("reading {}", path.display()))
                })
                .collect::<Result<Vec<_>>>()?;
            let mut wallet_id = [0; 32];
            OsRng.try_fill_bytes(&mut wallet_id)?;
            let manifest = Manifest {
                version: VERSION,
                wallet_id,
                threshold,
                signers,
            };
            manifest.validate()?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        Command::Create {
            directory,
            manifest,
            coordinator,
        } => {
            let manifest: Manifest = serde_json::from_reader(File::open(manifest)?)?;
            manifest.validate()?;
            eprintln!(
                "Wallet manifest fingerprint: {}",
                hex::encode(manifest.commitment()?)
            );
            let password = Zeroizing::new(rpassword::prompt_password(
                "Verify the fingerprint with the signers before entering your local passphrase: ",
            )?);
            let identity = LocalIdentity::load(&directory, password.as_bytes())?;
            let wallet = identity
                .create_wallet(&coordinator, manifest, &directory, password.as_bytes())
                .await?;
            println!("Address: {}", wallet.address);
            println!("Public key: {}", hex::encode(wallet.public_key));
        }
    }
    Ok(())
}
