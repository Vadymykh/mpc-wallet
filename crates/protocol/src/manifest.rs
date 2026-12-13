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
        let derivation_inputs =
            serde_json::to_vec(&("mpc-wallet/v1/wallet", threshold, &signers, nonce))?;
        let wallet_id = WalletId(Keccak256::digest(derivation_inputs).into());
        let wallet = Self {
            version: VERSION,
            wallet_id,
            threshold,
            signers,
        };
        wallet.validate()?;
        Ok(wallet)
    }

    /// Check the canonical order, configuration and wallet ID against the supplied nonce.
    pub fn verify_derivation(&self, nonce: [u8; 32]) -> Result<()> {
        ensure!(
            Self::derive(self.signers.clone(), self.threshold, nonce)? == *self,
            "wallet ID mismatch"
        );
        Ok(())
    }

    /// Checks the threshold and signers before signer indices or keys are used.
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == VERSION, "unsupported protocol version");
        ensure!(
            (2..=self.signers.len()).contains(&usize::from(self.threshold))
                && self.signers.len() <= MAX_SIGNERS,
            "expected 2 <= threshold <= signer count <= {MAX_SIGNERS}"
        );
        let mut signing = HashSet::new();
        let mut encryption = HashSet::new();
        for identity in &self.signers {
            let key = VerifyingKey::from_bytes(&identity.signing)?;
            ensure!(!key.is_weak(), "weak signing public key");
            ensure!(
                signing.insert(identity.signing) && encryption.insert(identity.encryption),
                "duplicate signer key"
            );
        }
        Ok(())
    }

    /// Hashes the serialized manifest, including signer order, for use in protocol transcripts.
    pub fn commitment(&self) -> Result<[u8; 32]> {
        Ok(Keccak256::digest(serde_json::to_vec(self)?).into())
    }

    /// Look up a signer by its zero-based position in the wallet.
    pub fn signer(&self, wallet_index: u16) -> Result<&Identity> {
        self.signers
            .get(usize::from(wallet_index))
            .context("unknown signer")
    }
}
