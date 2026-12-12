//! Native commands for signer enrollment, manifest generation, wallet creation,
//! and signing precomputed digests with locally stored shares.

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
    /// Sign a precomputed digest with the selected wallet participants.
    Sign {
        /// Directory containing the encrypted identity and wallet share.
        #[arg(long)]
        directory: PathBuf,
        /// Path to the wallet manifest agreed on during creation.
        #[arg(long)]
        manifest: PathBuf,
        /// Ordered, comma-separated zero-based wallet indices.
        #[arg(long, value_delimiter = ',', required = true)]
        participants: Vec<u16>,
        /// Fresh shared 32-byte session nonce in hex.
        #[arg(long)]
        nonce: String,
        /// 32-byte signing digest in hex, optionally prefixed with 0x.
        #[arg(long)]
        digest: String,
        /// Coordinator WebSocket URL for the signing session.
        #[arg(long, default_value = "ws://127.0.0.1:8080/v1/wallets/ws")]
        coordinator: String,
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
        Command::Sign {
            directory,
            manifest,
            participants,
            nonce,
            digest,
            coordinator,
        } => {
            let manifest: Manifest = serde_json::from_reader(File::open(manifest)?)?;
            manifest.validate()?;
            let mut session_nonce = [0; 32];
            hex::decode_to_slice(nonce, &mut session_nonce)?;
            let mut signing_digest = [0; 32];
            hex::decode_to_slice(
                digest.strip_prefix("0x").unwrap_or(&digest),
                &mut signing_digest,
            )
            .context("expected a 32-byte hex digest")?;
            eprintln!(
                "Wallet manifest fingerprint: {}",
                hex::encode(manifest.commitment()?)
            );
            eprintln!(
                "Participants: {participants:?}\nSigning digest: 0x{}",
                hex::encode(signing_digest)
            );
            let password = Zeroizing::new(rpassword::prompt_password(
                "Verify the wallet, participants and digest before entering your local passphrase: ",
            )?);
            let identity = LocalIdentity::load(&directory, password.as_bytes())?;
            let request = signer::SignRequest {
                manifest: &manifest,
                nonce: session_nonce,
                participants,
                digest: signing_digest,
            };
            let signature = identity
                .sign(&coordinator, request, &directory, password.as_bytes())
                .await?;
            println!("0x{}", hex::encode(signature));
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
