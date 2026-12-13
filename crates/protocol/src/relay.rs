//! Defines the WebSocket messages exchanged by signers and the coordinator.
//! Signs and verifies relay envelopes for each session.

use crate::{Identity, authentication::verify};
use anyhow::{Context, Result, ensure};
use ed25519_dalek::{Signer, SigningKey};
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

#[derive(Clone, Debug, Deserialize, Serialize)]
/// A private round always carries the HPKE key for its recipient.
pub enum Destination {
    /// Relay the round to every other signer in the session.
    Broadcast,
    /// Relay the HPKE ciphertext to a single signer.
    Private {
        /// Zero-based position in the session.
        recipient: u16,
        /// HPKE encapsulated key the recipient uses to open the ciphertext.
        encapsulated_key: Vec<u8>,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
/// Content carried inside a signed signer envelope.
pub enum Payload {
    /// A CGGMP24 round message for a single peer or all signers.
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
    pub session_commitment: [u8; 32],
    /// Index of the sender in the session.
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
        session_commitment: [u8; 32],
        sender: u16,
        sequence: u64,
        payload: Payload,
        key: &SigningKey,
    ) -> Result<Self> {
        let mut envelope = Self {
            session_commitment,
            sender,
            sequence,
            payload,
            signature: Vec::new(),
        };
        envelope.signature = key.sign(&envelope.transcript()?).to_vec();
        Ok(envelope)
    }

    /// Check the session commitment and authenticate the sender against the session signers.
    pub fn verify(&self, signers: &[Identity], commitment: [u8; 32]) -> Result<()> {
        ensure!(
            self.session_commitment == commitment,
            "message belongs to a different session"
        );
        verify(
            signers
                .get(usize::from(self.sender))
                .context("unknown signer")?,
            &self.transcript()?,
            &self.signature,
        )
    }

    /// Encode the envelope fields covered by the sender’s signature.
    fn transcript(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "mpc-wallet/v1/envelope",
            self.session_commitment,
            self.sender,
            self.sequence,
            &self.payload,
        ))?)
    }
}

#[derive(Debug, Deserialize, Serialize)]
/// Frames the coordinator sends to connected signers.
pub enum ServerMessage {
    /// Fresh connection nonce that a signer must bind to its authentication signature.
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
    use crate::{
        Manifest, Prehash, SessionAuthentication, SessionPurpose, SigningContext, VERSION, WalletId,
    };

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

    /// Changing the digest or participant order invalidates the challenge response.
    #[test]
    fn session_authentication_binds_digest_and_ordered_subset() -> Result<()> {
        let keys = [1, 2, 3].map(|wallet_index| SigningKey::from_bytes(&[wallet_index; 32]));
        let manifest = Manifest {
            version: VERSION,
            wallet_id: WalletId([4; 32]),
            threshold: 2,
            signers: keys
                .iter()
                .enumerate()
                .map(|(wallet_index, key)| Identity {
                    signing: key.verifying_key().to_bytes(),
                    encryption: [wallet_index as u8; 32],
                })
                .collect(),
        };
        let mut signing = SigningContext {
            nonce: [5; 32],
            wallet_indices: vec![2, 0],
            public_key: k256::SecretKey::from_slice(&[6; 32])?
                .public_key()
                .to_sec1_bytes()
                .to_vec(),
            digest: Prehash([7; 32]),
        };
        let challenge = [8; 32];
        let mut authentication = SessionAuthentication::new(
            manifest.clone(),
            SessionPurpose::Signing(signing.clone()),
            0,
            challenge,
            &keys[2],
        )?;
        let signers = signing.signers(&manifest)?;
        assert_eq!(
            signers,
            [manifest.signers[2].clone(), manifest.signers[0].clone()]
        );
        let commitment = authentication.verify(challenge)?;
        assert_eq!(commitment, signing.commitment(&manifest)?);
        let envelope = Envelope::new(commitment, 0, 1, Payload::AuxiliaryComplete, &keys[2])?;
        envelope.verify(&signers, commitment)?;
        assert!(envelope.verify(&manifest.signers, commitment).is_err());
        assert!(envelope.verify(&[], commitment).is_err());
        authentication.purpose = SessionPurpose::Signing(SigningContext {
            digest: Prehash([9; 32]),
            ..signing.clone()
        });
        assert!(authentication.verify(challenge).is_err());
        authentication.purpose = SessionPurpose::Creation;
        assert!(authentication.verify(challenge).is_err());
        let mut invalid_key = signing.clone();
        invalid_key.public_key[0] = 0;
        assert!(invalid_key.signers(&manifest).is_err());
        for invalid in [vec![0], vec![0, 0], vec![0, 3], vec![0, 1, 2]] {
            signing.wallet_indices = invalid;
            assert!(signing.signers(&manifest).is_err());
        }
        Ok(())
    }
}
