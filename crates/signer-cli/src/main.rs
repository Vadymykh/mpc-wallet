//! Interactive signer. Private keys and shares remain in the local signer directory.
mod review;
mod session;

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use signer::{Client, LocalIdentity};
use std::path::{Path, PathBuf};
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
        #[arg(long, default_value_t = format!("ws://127.0.0.1:8080{}", protocol::WALLET_ROUTE))]
        coordinator: String,
    },
}

/// Enroll a signer or open a session with an existing identity.
#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Action::Init { directory } => initialize(&directory),
        Action::Connect {
            directory,
            coordinator,
        } => connect(&directory, &coordinator).await,
    }
}

/// Save encrypted credentials locally and print only the public identity.
fn initialize(directory: &Path) -> Result<()> {
    let password = Zeroizing::new(rpassword::prompt_password("New local passphrase: ")?);
    let repeated = Zeroizing::new(rpassword::prompt_password("Repeat local passphrase: ")?);
    ensure!(*password == *repeated, "passphrases differ");
    let identity = LocalIdentity::initialize(directory, password.as_bytes())?;
    println!("{}", serde_json::to_string_pretty(&identity)?);
    Ok(())
}

/// Unlock the local signer for the lifetime of the authenticated connection.
async fn connect(directory: &Path, url: &str) -> Result<()> {
    let password = Zeroizing::new(rpassword::prompt_password("Local passphrase: ")?);
    let identity = LocalIdentity::load(directory, password.as_bytes())?;
    let client = Client::connect(url, &identity).await?;
    session::run(client, directory, password.as_bytes()).await
}
