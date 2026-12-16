//! Defines the public signing context and maps wallet indices to signing positions.
//! Verifies signatures, recovers Ethereum parity, and derives wallet addresses.

use crate::{Identity, Manifest, Prehash};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

/// Public signing context. Participants are key generation indices in signing order.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SigningContext {
    /// Fresh public nonce shared by all participants for this signing attempt.
    pub nonce: [u8; 32],
    /// Key generation indices in signing order. Each position is a session index.
    pub wallet_indices: Vec<u16>,
    /// Compressed SEC1 wallet public key used to verify the final signature.
    pub public_key: Vec<u8>,
    /// Precomputed digest agreed on by the signers.
    pub digest: Prehash,
}

impl SigningContext {
    /// Map dense signing indices to the selected wallet identities.
    pub fn signers(&self, manifest: &Manifest) -> Result<Vec<Identity>> {
        manifest.validate()?;
        ensure!(
            self.wallet_indices.len() == manifest.threshold as usize,
            "expected exactly threshold participants"
        );
        ensure!(
            self.public_key.len() == 33,
            "expected compressed public key"
        );
        k256::PublicKey::from_sec1_bytes(&self.public_key)?;
        let mut signers = Vec::with_capacity(self.wallet_indices.len());
        for &wallet_index in &self.wallet_indices {
            let signer = manifest.signer(wallet_index)?;
            ensure!(!signers.contains(signer), "duplicate signer index");
            signers.push(signer.clone());
        }
        Ok(signers)
    }

    /// Bind the wallet, participant order, nonce, public key, and digest to one signing attempt.
    pub fn commitment(&self, manifest: &Manifest) -> Result<[u8; 32]> {
        Ok(Keccak256::digest(serde_json::to_vec(&(
            "mpc-wallet/v1/signing-session",
            manifest.commitment()?,
            self,
        ))?)
        .into())
    }

    /// Verify compact low-S ECDSA and return the Ethereum recovery parity.
    pub fn verify(&self, bytes: &[u8]) -> Result<u8> {
        verify_signature(&self.public_key, &self.digest, bytes)
    }
}

/// Verify a compact Ethereum signature and derive its recovery parity.
pub fn verify_signature(public_key: &[u8], digest: &Prehash, bytes: &[u8]) -> Result<u8> {
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
    let key = VerifyingKey::from_sec1_bytes(public_key)?;
    let signature = Signature::from_slice(bytes)?;
    ensure!(signature.normalize_s().is_none(), "noncanonical signature");
    let recovery_id = RecoveryId::trial_recovery_from_prehash(&key, &digest.0, &signature)?;
    ensure!(
        !recovery_id.is_x_reduced(),
        "signature requires a fresh signing attempt"
    );
    Ok(recovery_id.to_byte())
}

/// Derives the Ethereum address from the last 20 bytes of the Keccak-256 public key hash.
pub fn ethereum_address(public_key: &[u8]) -> Result<String> {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    let public_key = k256::PublicKey::from_sec1_bytes(public_key)?;
    let uncompressed = public_key.to_encoded_point(false);
    // SEC1 prefixes uncompressed points with a format byte. Hash only the coordinates.
    let hash = Keccak256::digest(&uncompressed.as_bytes()[1..]);
    Ok(format!("0x{}", hex::encode(&hash[12..])))
}
