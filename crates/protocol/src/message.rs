//! Defines the WebSocket messages exchanged by signers and the coordinator.
//! Signs and verifies challenge responses and relay envelopes for each session.

use crate::{Identity, Manifest, Signing};
use anyhow::{Result, ensure};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
/// CGGMP24 phase running in a wallet creation or signing session.
pub enum Phase {
    /// Generate and verify the auxiliary material needed for signing.
    Auxiliary,
    /// Generate each local key share and the shared wallet public key.
    Keygen,
    /// Produce a threshold signature with the selected wallet signers.
    Signing,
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
    /// Sign the coordinator challenge for this session and signer position.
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

    /// Commit to the wallet manifest and, for signing, the agreed signing context.
    pub fn commitment(&self) -> Result<[u8; 32]> {
        match &self.signing {
            Some(signing) => signing.commitment(&self.manifest),
            None => self.manifest.commitment(),
        }
    }

    /// Verify the challenge response and return the roster for this session.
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

    /// Encode the session commitment, signer position, and challenge for signing.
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
/// A private round always carries the HPKE key for its recipient.
pub enum Destination {
    /// Relay the round to every other signer in the session.
    Broadcast,
    /// Relay the HPKE ciphertext to a single signer.
    Private {
        /// Zero-based position in the active session roster.
        recipient: u16,
        /// HPKE encapsulated key the recipient uses to open the ciphertext.
        encapsulated_key: Vec<u8>,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
/// Content carried inside a signed signer envelope.
pub enum Payload {
    /// A CGGMP24 round message for a single peer or the full roster.
    Round {
        /// Execution phase that produced this message.
        phase: Phase,
        /// Routing information covered by the envelope signature.
        destination: Destination,
        /// Serialized round data, encrypted for a private recipient and base64-encoded on the wire.
        #[serde(with = "round_bytes")]
        bytes: Vec<u8>,
    },
    /// The signer has finished its auxiliary protocol.
    AuxiliaryComplete,
    /// The signer reports the final threshold signature for peer confirmation.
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
/// Authenticated signer message bound to a particular session.
pub struct Envelope {
    /// Keccak-256 commitment to the wallet manifest and any signing context.
    pub manifest: [u8; 32],
    /// Index of the sender in the active session roster.
    pub sender: u16,
    /// Increasing per-sender counter used to reject replays.
    pub sequence: u64,
    /// Signed round data or session status message.
    pub payload: Payload,
    /// Ed25519 signature over the session commitment, sender, sequence, and payload.
    pub signature: Vec<u8>,
}

impl Envelope {
    /// Sign a payload with its session commitment, sender index, and sequence number.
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

    /// Check the session commitment and authenticate the sender against the roster.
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

    /// Encode the envelope fields covered by the sender’s signature.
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

/// Check an Ed25519 signature against the enrolled identity.
pub(crate) fn verify(identity: &Identity, bytes: &[u8], signature: &[u8]) -> Result<()> {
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

/// Base64 encoding for binary round data carried in JSON messages.
mod round_bytes {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    /// Encode round bytes as a Base64 string.
    pub(super) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    /// Decode a Base64 string into round bytes.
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
    use crate::VERSION;

    #[test]
    /// Reject private destinations missing either the recipient or the HPKE encapsulated key.
    fn private_destination_requires_both_fields() {
        for invalid in [
            r#"{"Private":{"recipient":1}}"#,
            r#"{"Private":{"encapsulated_key":[1]}}"#,
        ] {
            assert!(serde_json::from_str::<Destination>(invalid).is_err());
        }
    }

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
