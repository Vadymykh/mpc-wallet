//! Interactive commands, coordinator events, and terminal output.
use crate::review::Review;
use anyhow::{Result, bail};
use protocol::{
    Identity, Manifest, Prehash, RequestId, WalletId,
    workflow::{
        Event, SigningRequest, TransactionState, TransactionStatus, WalletState, WalletStatus,
    },
};
use signer::Client;
use std::{fs, io, path::Path};
use tokio::sync::mpsc;

/// Interactive operations available after authentication.
const HELP: &str = "create THRESHOLD NONCE_HEX|random IDENTITY_FILE...
inspect WALLET
join WALLET
prepare WALLET DIGEST_HEX JSON_FILE
approve WALLET REQUEST
quit";

/// Keep accepting commands after input errors. End the session if an event cannot be processed.
pub(super) async fn run(mut client: Client<'_>, directory: &Path, password: &[u8]) -> Result<()> {
    let mut review = Review::default();
    let mut lines = read_commands();
    loop {
        tokio::select! {
            line = lines.recv() => {
                let Some(line) = line else { break };
                if line.trim() == "quit" {
                    break;
                }
                if let Err(error) = handle_command(&review, &mut client, &line).await {
                    eprintln!("{error}");
                }
            }
            event = client.next() => {
                handle_event(&mut review, &mut client, event?, directory, password).await?;
            }
        }
    }
    Ok(())
}

/// Handle one explicit user action.
async fn handle_command(review: &Review, client: &mut Client<'_>, line: &str) -> Result<()> {
    let args = line.split_whitespace().collect::<Vec<_>>();
    match args.as_slice() {
        ["create", threshold, nonce, files @ ..] => {
            let nonce = if *nonce == "random" {
                rand::random()
            } else {
                decode_hex_32(nonce)?
            };
            let signers = files
                .iter()
                .map(|file| Ok(serde_json::from_slice::<Identity>(&fs::read(file)?)?))
                .collect::<Result<_>>()?;
            let manifest = Manifest::derive(signers, threshold.parse()?, nonce)?;
            println!(
                "Wallet {} nonce {}",
                hex::encode(manifest.wallet_id.0),
                hex::encode(nonce)
            );
            client.join_wallet(manifest, nonce).await
        }
        ["inspect", wallet_id] => {
            client
                .inspect_wallet(WalletId(decode_hex_32(wallet_id)?))
                .await
        }
        ["join", wallet_id] => {
            let wallet_state = review.wallet(WalletId(decode_hex_32(wallet_id)?))?;
            client
                .join_wallet(wallet_state.manifest.clone(), wallet_state.nonce)
                .await
        }
        ["prepare", wallet_id, digest, file] => {
            let manifest = review
                .wallet(WalletId(decode_hex_32(wallet_id)?))?
                .manifest
                .clone();
            let request = SigningRequest {
                id: RequestId(rand::random()),
                digest: Prehash(decode_hex_32(digest)?),
                json: fs::read_to_string(file)?,
            };
            client.approve_transaction(manifest, request).await
        }
        ["approve", wallet_id, request_id] => {
            let manifest = review
                .wallet(WalletId(decode_hex_32(wallet_id)?))?
                .manifest
                .clone();
            let request =
                review.request(manifest.wallet_id, RequestId(decode_hex_32(request_id)?))?;
            client.approve_transaction(manifest, request.clone()).await
        }
        _ => bail!(HELP),
    }
}

/// Update the review state and participate in locally authorized attempts.
async fn handle_event(
    review: &mut Review,
    client: &mut Client<'_>,
    event: Event,
    directory: &Path,
    password: &[u8],
) -> Result<()> {
    match event {
        Event::Synced => {
            println!("Connected. Verify public keys and digests before approving.\n{HELP}")
        }
        Event::Error(error) => eprintln!("Coordinator error {error:?}"),
        Event::Preview(wallet_state) | Event::WalletUpdated(wallet_state) => {
            show_wallet(review.record_wallet(wallet_state)?)?
        }
        Event::Create(manifest, creation_consents) => {
            println!("Creating wallet {}", hex::encode(manifest.wallet_id.0));
            client
                .create_wallet(manifest, &creation_consents, directory, password)
                .await?;
        }
        Event::Transaction(transaction) => {
            review.record_transaction(&transaction)?;
            show_transaction(&transaction);
            if let Some(signature) = client
                .sign_if_authorized(&transaction, directory, password)
                .await?
            {
                println!("Locally verified signature 0x{}", hex::encode(signature));
            }
        }
    }
    Ok(())
}

/// Show the digest and unverified description before attempting to sign.
fn show_transaction(transaction: &TransactionState) {
    let request = &transaction.request;
    println!(
        "Wallet {} request {} approvals {} digest 0x{} unverified JSON {:?}",
        hex::encode(transaction.wallet_id.0),
        hex::encode(request.id.0),
        transaction.approvals.len(),
        hex::encode(request.digest.0),
        request.json
    );
    if let TransactionStatus::Signed(signature) = &transaction.status {
        println!(
            "Coordinator reported signature 0x{}",
            hex::encode(signature)
        );
    }
}

/// Display membership and complete public identities for out-of-band verification.
fn show_wallet(wallet_state: &WalletState) -> Result<()> {
    let manifest = &wallet_state.manifest;
    println!(
        "Wallet {} {}, threshold {}, joined {:?}, nonce {}",
        hex::encode(manifest.wallet_id.0),
        match wallet_state.status {
            WalletStatus::Pending => "Pending",
            WalletStatus::Creating => "Creating",
            WalletStatus::Created { .. } => "Created",
            WalletStatus::Failed => "Failed",
        },
        manifest.threshold,
        wallet_state.joined,
        hex::encode(wallet_state.nonce)
    );
    for (wallet_index, signer) in manifest.signers.iter().enumerate() {
        println!("{wallet_index} {}", serde_json::to_string(signer)?);
    }
    if let WalletStatus::Created { public_key } = &wallet_state.status {
        println!("Address {}", protocol::ethereum_address(public_key)?);
    }
    Ok(())
}

/// Keep blocking terminal reads off the async executor.
fn read_commands() -> mpsc::Receiver<String> {
    let (sender, lines) = mpsc::channel(8);
    std::thread::spawn(move || {
        for line in io::stdin().lines().map_while(Result::ok) {
            if sender.blocking_send(line).is_err() {
                break;
            }
        }
    });
    lines
}

/// Decode exactly 32 bytes of hex with an optional 0x prefix.
fn decode_hex_32(value: &str) -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value.strip_prefix("0x").unwrap_or(value), &mut bytes)?;
    Ok(bytes)
}
