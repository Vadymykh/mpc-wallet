//! Defines the public signing context and maps wallet indices to signing positions.
//! Verifies signatures, recovers Ethereum parity, and derives wallet addresses.

use crate::Manifest;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

/// Public signing context. Participants are key generation indices in signing order.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Signing {
    /// Fresh public nonce shared by all participants for this signing attempt.
    pub nonce: [u8; 32],
    /// Key generation indices in signing order. Each position is a session index.
    pub participants: Vec<u16>,
    /// Compressed SEC1 wallet public key used to verify the final signature.
    pub public_key: Vec<u8>,
    /// Precomputed digest agreed on by the signers.
    pub digest: [u8; 32],
}

impl Signing {
    /// Map dense signing indices to the selected wallet identities.
    pub fn roster(&self, wallet: &Manifest) -> Result<Manifest> {
        wallet.validate()?;
        ensure!(
            self.participants.len() == wallet.threshold as usize,
            "expected exactly threshold participants"
        );
        ensure!(
            self.public_key.len() == 33,
            "expected compressed public key"
        );
        k256::PublicKey::from_sec1_bytes(&self.public_key)?;
        let signers = self
            .participants
            .iter()
            .map(|&i| wallet.signer(i).cloned())
            .collect::<Result<_>>()?;
        let roster = Manifest {
            signers,
            ..wallet.clone()
        };
        roster.validate()?;
        Ok(roster)
    }

    /// Bind the wallet, participant order, nonce, public key, and digest to one signing attempt.
    pub fn commitment(&self, wallet: &Manifest) -> Result<[u8; 32]> {
        Ok(Keccak256::digest(serde_json::to_vec(&(
            "mpc-wallet/v1/sign",
            wallet.commitment()?,
            self,
        ))?)
        .into())
    }

    /// Verify compact low-S ECDSA and return the Ethereum recovery parity.
    pub fn verify(&self, bytes: &[u8]) -> Result<u8> {
        use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
        let key = VerifyingKey::from_sec1_bytes(&self.public_key)?;
        let signature = Signature::from_slice(bytes)?;
        ensure!(signature.normalize_s().is_none(), "noncanonical signature");
        let id = RecoveryId::trial_recovery_from_prehash(&key, &self.digest, &signature)?;
        ensure!(
            !id.is_x_reduced(),
            "signature requires a fresh signing attempt"
        );
        Ok(id.to_byte())
    }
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
