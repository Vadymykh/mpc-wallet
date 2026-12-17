//! Defines public signer identities, the ordered wallet signers, and the signing threshold.
//! Validates the configuration and computes the commitment used to identify it.

use crate::{MAX_SIGNERS, VERSION, WalletId};
use anyhow::{Context, Result, ensure};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::collections::HashSet;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
/// Public identity used to authenticate and encrypt traffic for one signer.
pub struct Identity {
    /// Ed25519 public key used to verify joins and signed envelopes.
    pub signing: [u8; 32],
    /// X25519 public key used to encrypt private rounds with HPKE.
    pub encryption: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
/// Wallet configuration each signer reviews before joining.
pub struct Manifest {
    /// Wire protocol version used by this manifest.
    pub version: u8,
    /// Identifier derived from the signers, threshold and wallet nonce.
    pub wallet_id: WalletId,
    /// Public value distinguishing creation attempts with the same configuration.
    pub nonce: [u8; 32],
    /// Number of signers required for a future wallet signature.
    pub threshold: u16,
    /// Ordered signers whose positions are the CGGMP24 key generation indices.
    pub signers: Vec<Identity>,
}

impl Identity {
    /// Locate both public keys in wallet or session order.
    pub fn index_in(&self, signers: &[Identity]) -> Result<u16> {
        let index = signers
            .iter()
            .position(|signer| signer == self)
            .context("not a participant")?;
        Ok(u16::try_from(index)?)
    }
}

impl Manifest {
    /// Sort signers by Ed25519 key and derive the wallet ID from the roster, threshold and nonce.
    pub fn derive(mut signers: Vec<Identity>, threshold: u16, nonce: [u8; 32]) -> Result<Self> {
        signers.sort_by_key(|signer| signer.signing);
        let wallet = Self {
            version: VERSION,
            wallet_id: Self::derive_id(&signers, threshold, nonce)?,
            nonce,
            threshold,
            signers,
        };
        wallet.validate_configuration()?;
        Ok(wallet)
    }

    /// Verify the configuration, canonical signer order and wallet ID.
    pub fn validate(&self) -> Result<()> {
        self.validate_configuration()?;
        ensure!(
            Self::derive_id(&self.signers, self.threshold, self.nonce)? == self.wallet_id,
            "wallet ID mismatch"
        );
        Ok(())
    }

    /// Look up a signer by its zero-based position in the wallet.
    pub fn signer(&self, wallet_index: u16) -> Result<&Identity> {
        self.signers
            .get(usize::from(wallet_index))
            .context("unknown signer")
    }

    /// Commit to the ordered roster, threshold and creation nonce.
    fn derive_id(signers: &[Identity], threshold: u16, nonce: [u8; 32]) -> Result<WalletId> {
        let inputs = serde_json::to_vec(&("mpc-wallet/v1/wallet", threshold, signers, nonce))?;
        Ok(WalletId(Keccak256::digest(inputs).into()))
    }

    /// Check the protocol version, threshold and ordered signer keys.
    fn validate_configuration(&self) -> Result<()> {
        ensure!(self.version == VERSION, "unsupported protocol version");
        ensure!(
            (2..=self.signers.len()).contains(&usize::from(self.threshold))
                && self.signers.len() <= MAX_SIGNERS,
            "expected 2 <= threshold <= signer count <= {MAX_SIGNERS}"
        );
        ensure!(
            self.signers
                .windows(2)
                .all(|pair| pair[0].signing < pair[1].signing),
            "signing keys must be unique and sorted"
        );
        let mut encryption = HashSet::new();
        for identity in &self.signers {
            let key = VerifyingKey::from_bytes(&identity.signing)?;
            ensure!(!key.is_weak(), "weak signing public key");
            ensure!(
                encryption.insert(identity.encryption),
                "duplicate signer key"
            );
        }
        Ok(())
    }
}

/// Generate deterministic public identities for protocol tests.
#[cfg(test)]
pub(crate) fn test_identity(seed: u8) -> Identity {
    Identity {
        signing: ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
        encryption: [seed; 32],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a valid two-member wallet for validation scenarios.
    fn wallet() -> Result<Manifest> {
        Manifest::derive(vec![test_identity(1), test_identity(2)], 2, [0; 32])
    }

    /// Input order is irrelevant, while a fresh nonce creates a distinct wallet.
    #[test]
    fn wallet_namespace() -> Result<()> {
        let original = wallet()?;
        original.validate()?;
        let reversed =
            Manifest::derive(vec![test_identity(2), test_identity(1)], 2, original.nonce)?;
        let fresh = Manifest::derive(original.signers.clone(), 2, [1; 32])?;
        assert_eq!(original, reversed);
        assert_ne!(original.wallet_id, fresh.wallet_id);
        Ok(())
    }

    /// A substituted creation nonce invalidates the original wallet ID.
    #[test]
    fn rejects_tampered_nonce() -> Result<()> {
        let mut manifest = wallet()?;
        manifest.nonce[0] ^= 1;
        assert!(manifest.validate().is_err());
        Ok(())
    }

    /// A claimed wallet ID must match the supplied configuration.
    #[test]
    fn rejects_incorrect_wallet_id() -> Result<()> {
        let mut manifest = wallet()?;
        manifest.wallet_id.0[0] ^= 1;
        assert!(manifest.validate().is_err());
        Ok(())
    }

    /// Even a matching hash cannot authorize a noncanonical roster.
    #[test]
    fn rejects_noncanonical_signer_order() -> Result<()> {
        let mut manifest = wallet()?;
        manifest.signers.reverse();
        manifest.wallet_id =
            Manifest::derive_id(&manifest.signers, manifest.threshold, manifest.nonce)?;
        assert!(manifest.validate().is_err());
        Ok(())
    }
}
