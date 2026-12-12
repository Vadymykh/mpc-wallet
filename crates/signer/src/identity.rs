//! Generates and unlocks local Ed25519 and X25519 keys for authentication and
//! private round messages. Exposes the public keys for wallet enrollment.

use crate::storage;
use anyhow::Result;
use ed25519_dalek::SigningKey;
use hpke::{Deserializable, Kem, Serializable, kem::X25519HkdfSha256};
use protocol::Identity;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// HPKE key encapsulation mechanism used for private signer messages.
pub(crate) type Encryption = X25519HkdfSha256;

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
/// Serializable private enrollment keys held in encrypted local storage.
struct IdentitySecrets {
    /// Ed25519 signing seed.
    signing: [u8; 32],
    /// X25519 private key bytes.
    encryption: [u8; 32],
}

/// Unlocked enrollment identity for a single signer.
pub struct LocalIdentity {
    /// Private key used to sign joins and relay envelopes.
    pub(crate) signing: SigningKey,
    /// Private HPKE recipient key used to open messages addressed to this signer.
    pub(crate) encryption: <Encryption as Kem>::PrivateKey,
}

impl LocalIdentity {
    /// Generates enrollment keys, stores them in a local `identity.enc` file encrypted with
    /// the supplied password, and returns the public identity for enrollment.
    /// Fails if `identity.enc` already exists.
    pub fn initialize(directory: &Path, password: &[u8]) -> Result<Identity> {
        fs::create_dir_all(directory)?;
        let signing = SigningKey::generate(&mut OsRng);
        let (encryption, _) = Encryption::gen_keypair(&mut OsRng);
        let secrets = IdentitySecrets {
            signing: signing.to_bytes(),
            encryption: encryption.to_bytes().into(),
        };
        storage::save(
            &directory.join("identity.enc"),
            password,
            b"mpc-wallet identity",
            &secrets,
        )?;
        Ok(Self {
            signing,
            encryption,
        }
        .public())
    }

    /// Unlocks the local `identity.enc` file with the supplied password and restores the
    /// private keys used to sign and decrypt protocol messages.
    pub fn load(directory: &Path, password: &[u8]) -> Result<Self> {
        let secrets: IdentitySecrets = storage::load(
            &directory.join("identity.enc"),
            password,
            b"mpc-wallet identity",
        )?;
        Ok(Self {
            signing: SigningKey::from_bytes(&secrets.signing),
            encryption: <Encryption as Kem>::PrivateKey::from_bytes(&secrets.encryption)?,
        })
    }

    /// Derives the Ed25519 verification key and X25519 recipient key for the signer roster.
    pub fn public(&self) -> Identity {
        Identity {
            signing: self.signing.verifying_key().to_bytes(),
            encryption: Encryption::sk_to_pk(&self.encryption).to_bytes().into(),
        }
    }
}
