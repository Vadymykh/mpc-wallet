//! Connection challenge responses.
use super::verify;
use crate::Identity;
use anyhow::Result;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};

/// The Ed25519 signature binds both public keys to this connection’s challenge.
/// It proves possession of the signing key only.
#[derive(Serialize, Deserialize)]
pub struct Login {
    /// Authentication and encryption keys.
    pub identity: Identity,
    /// Signature bound to the server challenge.
    pub signature: Vec<u8>,
}

impl Login {
    /// Authenticate with the local identity key.
    pub fn new(identity: Identity, challenge: [u8; 32], key: &SigningKey) -> Result<Self> {
        let signature = key.sign(&Self::transcript(&identity, challenge)?).to_vec();
        Ok(Self {
            identity,
            signature,
        })
    }

    /// Reject proofs captured on a different connection.
    pub fn verify(&self, challenge: [u8; 32]) -> Result<()> {
        verify(
            &self.identity,
            &Self::transcript(&self.identity, challenge)?,
            &self.signature,
        )
    }

    /// Bind both public keys and the fresh challenge to this operation.
    fn transcript(identity: &Identity, challenge: [u8; 32]) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "mpc-wallet/v1/login",
            identity,
            challenge,
        ))?)
    }
}
