//! Session challenge responses.
use super::verify;
use crate::{Manifest, SessionPurpose};
use anyhow::{Context, Result};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
/// Challenge response proving that a signer controls a key in the manifest.
pub struct SessionAuthentication {
    /// Full wallet configuration the signer is joining.
    pub manifest: Manifest,
    /// Operation covered by the challenge response.
    pub purpose: SessionPurpose,
    /// Index in the ordered session signers.
    pub session_index: u16,
    /// Ed25519 signature over the session commitment, signer index, and challenge.
    pub signature: Vec<u8>,
}

impl SessionAuthentication {
    /// Sign the coordinator challenge for this session and signer position.
    pub fn new(
        manifest: Manifest,
        purpose: SessionPurpose,
        session_index: u16,
        challenge: [u8; 32],
        key: &SigningKey,
    ) -> Result<Self> {
        manifest.validate()?;
        let commitment = purpose.commitment(manifest.wallet_id)?;
        let signature = key
            .sign(&Self::transcript(commitment, session_index, challenge)?)
            .to_vec();
        Ok(Self {
            manifest,
            purpose,
            session_index,
            signature,
        })
    }

    /// Return the authenticated commitment for session lookup.
    pub fn verify(&self, challenge: [u8; 32]) -> Result<[u8; 32]> {
        let signers = self.purpose.signers(&self.manifest)?;
        let commitment = self.purpose.commitment(self.manifest.wallet_id)?;
        verify(
            signers
                .get(usize::from(self.session_index))
                .context("unknown signer")?,
            &Self::transcript(commitment, self.session_index, challenge)?,
            &self.signature,
        )?;
        Ok(commitment)
    }

    /// Encode the session commitment, signer position, and challenge for signing.
    fn transcript(
        commitment: [u8; 32],
        session_index: u16,
        challenge: [u8; 32],
    ) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "mpc-wallet/v1/session-authentication",
            commitment,
            session_index,
            challenge,
        ))?)
    }
}
