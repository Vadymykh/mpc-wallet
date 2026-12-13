//! Local wallet records and durable reservations for single-use MPC attempts.
use crate::{LocalIdentity, storage};
use anyhow::{Context, Result, ensure};
use cggmp24::{KeyShare, suite::Secp256k1};
use protocol::{Manifest, SigningContext, WalletId};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, PartialEq, Eq)]
/// Public result returned after every signer confirms saving its share.
pub struct PublicWallet {
    /// Shared secp256k1 public key in compressed SEC1 format.
    pub public_key: Vec<u8>,
    /// Ethereum address derived from the shared public key.
    pub address: String,
}

#[derive(Serialize, Deserialize)]
/// Wallet record encrypted and saved on an individual signer.
pub(crate) struct StoredWallet {
    /// Agreed wallet identifier, threshold, and ordered signers.
    manifest: Manifest,
    /// Index at which this signer participated in key generation.
    wallet_index: u16,
    /// Local secret share together with the auxiliary material required for signing.
    share: KeyShare<Secp256k1>,
}

impl StoredWallet {
    /// Reserve the wallet ID before connecting or starting key generation.
    pub(crate) fn reserve_creation(directory: &Path, id: WalletId, password: &[u8]) -> Result<()> {
        ensure!(!password.is_empty(), "passphrase must not be empty");
        let wallet_id = hex::encode(id.0);
        let attempt_path = directory.join(format!("{wallet_id}.attempt"));
        fs::File::create_new(&attempt_path)
            .with_context(|| format!("reserving wallet attempt {}", attempt_path.display()))?
            .sync_all()?;

        Ok(())
    }

    /// Encrypt the share before confirming storage to peers.
    pub(crate) fn save(
        directory: &Path,
        password: &[u8],
        manifest: Manifest,
        wallet_index: u16,
        share: KeyShare<Secp256k1>,
    ) -> Result<()> {
        storage::save(
            &Self::path(directory, manifest.wallet_id),
            password,
            Self::LABEL,
            &Self {
                manifest,
                wallet_index,
                share,
            },
        )
    }

    /// Release a decrypted record only for the expected wallet, identity and public key.
    pub(crate) fn load(
        directory: &Path,
        password: &[u8],
        manifest: &Manifest,
        identity: &LocalIdentity,
        signing: &SigningContext,
    ) -> Result<Self> {
        let wallet: Self = storage::load(
            &Self::path(directory, manifest.wallet_id),
            password,
            Self::LABEL,
        )?;
        ensure!(
            &wallet.manifest == manifest
                && manifest.signer(wallet.wallet_index)? == &identity.public(),
            "wallet or identity mismatch"
        );
        ensure!(
            wallet.share.core.shared_public_key.to_bytes(true).as_ref()
                == signing.public_key.as_slice(),
            "signing public key differs from local share"
        );
        Ok(wallet)
    }

    /// Persist each nonce once, including across restarts and failed attempts.
    pub(crate) fn reserve_signing(&self, directory: &Path, nonce: [u8; 32]) -> Result<()> {
        let wallet_id = hex::encode(self.manifest.wallet_id.0);
        fs::File::create_new(directory.join(format!("{wallet_id}.{}.sign", hex::encode(nonce))))
            .context("reserving signing attempt (use a fresh nonce for retries)")?
            .sync_all()?;
        Ok(())
    }

    /// Borrow this signer's share for the local signing protocol.
    pub(crate) fn share(&self) -> &KeyShare<Secp256k1> {
        &self.share
    }

    /// Associated data for encrypted wallet records.
    const LABEL: &[u8] = b"mpc-wallet share";

    /// Identify the local file by the canonical wallet ID.
    fn path(directory: &Path, id: WalletId) -> PathBuf {
        directory.join(format!("{}.share.enc", hex::encode(id.0)))
    }
}
