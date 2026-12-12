//! Defines public signer identities, the ordered wallet roster, and the signing threshold.
//! Validates the configuration and computes the commitment used to identify it.

use crate::{MAX_SIGNERS, VERSION};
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
/// Wallet creation configuration agreed on by all participants.
pub struct Manifest {
    /// Wire protocol version used by this manifest.
    pub version: u8,
    /// Random identifier unique to this wallet creation attempt.
    pub wallet_id: [u8; 32],
    /// Number of signers required for a future wallet signature.
    pub threshold: u16,
    /// Ordered roster whose positions are the CGGMP24 key generation indices.
    pub signers: Vec<Identity>,
}

impl Manifest {
    /// Checks the threshold and roster before signer indices or keys are used.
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

    /// Hashes the serialized manifest, including roster order, for use in protocol transcripts.
    pub fn commitment(&self) -> Result<[u8; 32]> {
        Ok(Keccak256::digest(serde_json::to_vec(self)?).into())
    }

    /// Look up a signer by its zero-based position in this roster.
    pub fn signer(&self, index: u16) -> Result<&Identity> {
        self.signers
            .get(usize::from(index))
            .context("unknown signer")
    }
}
