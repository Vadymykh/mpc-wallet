//! Versioned wallet messages shared by the coordinator and signers.

use anyhow::{Context, Result, ensure};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::collections::HashSet;

pub const VERSION: u8 = 1;
pub const MAX_SIGNERS: usize = 16;
pub const MAX_FRAME: usize = 2 * 1024 * 1024;
pub const CREATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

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

    pub fn signer(&self, index: u16) -> Result<&Identity> {
        self.signers
            .get(usize::from(index))
            .context("unknown signer")
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
/// CGGMP24 protocol currently running on a wallet creation connection.
pub enum Phase {
    /// Generate and verify the auxiliary material needed for signing.
    Auxiliary,
    /// Generate each local key share and the shared wallet public key.
    Keygen,
    Signing,
}

/// Public signing context. Participants are key generation indices in signing order.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Signing {
    /// Fresh public nonce shared by all participants for this signing attempt.
    pub nonce: [u8; 32],
    /// Key generation indices in signing order. Each position is a session index.
    pub participants: Vec<u16>,
    /// Compressed SEC1 wallet public key used to verify the final signature.
    pub public_key: Vec<u8>,
    /// Keccak-256 hash of the prepared bytes agreed on by the signers.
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

#[derive(Debug, Deserialize, Serialize)]
/// Challenge response proving that a signer controls a key in the manifest.
pub struct Join {
    /// Full wallet configuration the signer is joining.
    pub manifest: Manifest,
    /// Signing context for this attempt, omitted during wallet creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<Signing>,
    /// Index in the full roster during creation or the selected subset during signing.
    pub signer: u16,
    /// Ed25519 signature over the session commitment, signer index, and challenge.
    pub signature: Vec<u8>,
}

impl Join {
    pub fn new(
        manifest: Manifest,
        signing: Option<Signing>,
        signer: u16,
        challenge: [u8; 32],
        key: &SigningKey,
    ) -> Result<Self> {
        let mut join = Self {
            manifest,
            signing,
            signer,
            signature: Vec::new(),
        };
        join.signature = key.sign(&join.transcript(challenge)?).to_vec();
        Ok(join)
    }

    pub fn commitment(&self) -> Result<[u8; 32]> {
        match &self.signing {
            Some(signing) => signing.commitment(&self.manifest),
            None => self.manifest.commitment(),
        }
    }

    pub fn verify(&self, challenge: [u8; 32]) -> Result<Manifest> {
        self.manifest.validate()?;
        let roster = match &self.signing {
            Some(signing) => signing.roster(&self.manifest)?,
            None => self.manifest.clone(),
        };
        verify(
            roster.signer(self.signer)?,
            &self.transcript(challenge)?,
            &self.signature,
        )?;
        Ok(roster)
    }

    fn transcript(&self, challenge: [u8; 32]) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "mpc-wallet/v1/join",
            self.commitment()?,
            self.signer,
            challenge,
        ))?)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
/// Content carried inside a signed signer envelope.
pub enum Payload {
    /// A CGGMP24 round message for a single peer or the full roster.
    Round {
        /// Execution phase that produced this message.
        phase: Phase,
        /// Recipient roster index, or `None` for a broadcast.
        recipient: Option<u16>,
        /// HPKE encapsulated public key for a private message, absent for broadcasts.
        encapsulated_key: Option<Vec<u8>>,
        /// Serialized round data, encrypted for a private recipient and base64-encoded on the wire.
        #[serde(with = "round_bytes")]
        bytes: Vec<u8>,
    },
    /// The signer has finished its auxiliary protocol.
    AuxiliaryComplete,
    Signed {
        /// Compact ECDSA signature with 32-byte r followed by 32-byte low-s.
        signature: Vec<u8>,
    },
    /// The signer has saved its completed share locally.
    Stored {
        /// Compressed SEC1 wallet public key reported by the signer.
        public_key: Vec<u8>,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
/// Authenticated signer message bound to a particular wallet manifest.
pub struct Envelope {
    /// Keccak-256 commitment to the serialized wallet manifest.
    pub manifest: [u8; 32],
    /// Index of the sender in the manifest roster.
    pub sender: u16,
    /// Increasing per-sender counter used to reject replays.
    pub sequence: u64,
    /// Signed round data or session status message.
    pub payload: Payload,
    /// Ed25519 signature over the manifest commitment, sender, sequence, and payload.
    pub signature: Vec<u8>,
}

impl Envelope {
    pub fn new(
        manifest: [u8; 32],
        sender: u16,
        sequence: u64,
        payload: Payload,
        key: &SigningKey,
    ) -> Result<Self> {
        let mut envelope = Self {
            manifest,
            sender,
            sequence,
            payload,
            signature: Vec::new(),
        };
        envelope.signature = key.sign(&envelope.transcript()?).to_vec();
        Ok(envelope)
    }

    pub fn verify(&self, manifest: &Manifest, commitment: [u8; 32]) -> Result<()> {
        ensure!(
            self.manifest == commitment,
            "message belongs to a different wallet"
        );
        verify(
            manifest.signer(self.sender)?,
            &self.transcript()?,
            &self.signature,
        )
    }

    fn transcript(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "mpc-wallet/v1/envelope",
            self.manifest,
            self.sender,
            self.sequence,
            &self.payload,
        ))?)
    }
}

fn verify(identity: &Identity, bytes: &[u8], signature: &[u8]) -> Result<()> {
    VerifyingKey::from_bytes(&identity.signing)?
        .verify_strict(bytes, &Signature::from_slice(signature)?)?;
    Ok(())
}

#[derive(Debug, Deserialize, Serialize)]
/// Frames the coordinator sends to connected signers.
pub enum ServerMessage {
    /// Fresh connection nonce that a signer must bind to its join signature.
    Challenge([u8; 32]),
    /// Signal to begin the specified phase after the coordinator reaches its barrier.
    Start(Phase),
    /// Signed envelope forwarded from another signer.
    Relay(Envelope),
    /// Human-readable reason the coordinator rejected or aborted the connection.
    Error(String),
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

mod round_bytes {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        let text = <&str>::deserialize(deserializer)?;
        STANDARD.decode(text).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_join_binds_digest_and_ordered_subset() -> Result<()> {
        let keys = [1, 2, 3].map(|i| SigningKey::from_bytes(&[i; 32]));
        let wallet = Manifest {
            version: VERSION,
            wallet_id: [4; 32],
            threshold: 2,
            signers: keys
                .iter()
                .enumerate()
                .map(|(i, key)| Identity {
                    signing: key.verifying_key().to_bytes(),
                    encryption: [i as u8; 32],
                })
                .collect(),
        };
        let mut context = Signing {
            nonce: [5; 32],
            participants: vec![2, 0],
            public_key: k256::SecretKey::from_slice(&[6; 32])?
                .public_key()
                .to_sec1_bytes()
                .to_vec(),
            digest: [7; 32],
        };
        let challenge = [8; 32];
        let mut join = Join::new(
            wallet.clone(),
            Some(context.clone()),
            0,
            challenge,
            &keys[2],
        )?;
        assert_eq!(
            join.verify(challenge)?.signers,
            [wallet.signers[2].clone(), wallet.signers[0].clone()]
        );
        join.signing.as_mut().unwrap().digest[0] ^= 1;
        assert!(join.verify(challenge).is_err());
        for invalid in [vec![0], vec![0, 0], vec![0, 3], vec![0, 1, 2]] {
            context.participants = invalid;
            assert!(context.roster(&wallet).is_err());
        }
        Ok(())
    }
}
