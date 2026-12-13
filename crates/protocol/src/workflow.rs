//! Authenticated wallet membership and transaction approval messages.
use crate::{Identity, Manifest, Signing, VERSION, message::verify};
use anyhow::{Result, ensure};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

/// Public identifier or digest.
pub type Id = [u8; 32];

impl Manifest {
    /// Canonicalize verified identities and namespace independent wallets by a public nonce.
    pub fn derive(mut signers: Vec<Identity>, threshold: u16, nonce: Id) -> Result<Self> {
        signers.sort_by_key(|s| s.signing);
        let wallet_id = Keccak256::digest(serde_json::to_vec(&(
            "mpc-wallet/v1/wallet",
            threshold,
            &signers,
            nonce,
        ))?)
        .into();
        let wallet = Self {
            version: VERSION,
            wallet_id,
            threshold,
            signers,
        };
        wallet.validate()?;
        Ok(wallet)
    }
}

/// Proof of control of a complete public identity on one connection.
#[derive(Serialize, Deserialize)]
pub struct Login {
    /// Authentication and encryption keys.
    pub identity: Identity,
    /// Signature bound to the server challenge.
    pub signature: Vec<u8>,
}

impl Login {
    /// Bind both public keys and the fresh challenge to this operation.
    fn bytes(identity: &Identity, challenge: Id) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "mpc-wallet/v1/login",
            identity,
            challenge,
        ))?)
    }

    /// Authenticate with the local identity key.
    pub fn new(identity: Identity, challenge: Id, key: &SigningKey) -> Result<Self> {
        let signature = key.sign(&Self::bytes(&identity, challenge)?).to_vec();
        Ok(Self {
            identity,
            signature,
        })
    }

    /// Reject proofs captured on a different connection.
    pub fn verify(&self, challenge: Id) -> Result<()> {
        verify(
            &self.identity,
            &Self::bytes(&self.identity, challenge)?,
            &self.signature,
        )
    }
}

/// Immutable inputs for a single authorization.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Request {
    /// Random client-generated request ID.
    pub id: Id,
    /// Exact prehash provided to CGGMP24.
    pub digest: Id,
    /// Unverified JSON for manual review, signed byte for byte.
    pub json: String,
}

impl Request {
    /// Bound the review data and require a JSON object.
    pub fn validate(&self) -> Result<()> {
        ensure!(self.json.len() <= 65536, "transaction too large");
        ensure!(
            serde_json::from_str::<serde_json::Value>(&self.json)?.is_object(),
            "expected JSON object"
        );
        Ok(())
    }
}

/// Signed consent to create a wallet or sign a specific transaction.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Consent {
    /// Position in the canonical full roster.
    pub signer: u16,
    /// Ed25519 signature of the scoped action.
    pub signature: Vec<u8>,
}

impl Consent {
    /// Absence of a request denotes explicit membership and creation consent.
    fn bytes(wallet: &Manifest, request: Option<&Request>) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "mpc-wallet/v1/consent",
            wallet.commitment()?,
            request,
        ))?)
    }

    /// Sign only the exact configuration and request reviewed locally.
    pub fn new(
        wallet: &Manifest,
        request: Option<&Request>,
        signer: u16,
        key: &SigningKey,
    ) -> Result<Self> {
        Ok(Self {
            signer,
            signature: key.sign(&Self::bytes(wallet, request)?).to_vec(),
        })
    }

    /// Check the approval against the pinned roster.
    pub fn verify(&self, wallet: &Manifest, request: Option<&Request>) -> Result<()> {
        verify(
            wallet.signer(self.signer)?,
            &Self::bytes(wallet, request)?,
            &self.signature,
        )
    }
}

/// Operations on the persistent authenticated connection.
#[derive(Serialize, Deserialize)]
pub enum Command {
    /// Preview a wallet by ID without subscribing.
    Inspect(Id),
    /// Initialize or explicitly join the exact reviewed wallet.
    Join {
        /// Public uniqueness input.
        nonce: Id,
        /// Canonical configuration.
        wallet: Manifest,
        /// Signed membership and readiness for creation.
        consent: Consent,
    },
    /// Prepare and approve atomically, or approve the same immutable request.
    Approve {
        /// Wallet that owns the request.
        wallet_id: Id,
        /// Full reviewed inputs.
        request: Request,
        /// Signed approval and readiness for this connection.
        consent: Consent,
    },
}

/// Current creation lifecycle.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Status {
    /// Waiting for every member to join and be ready.
    Pending,
    /// Active distributed key generation.
    Creating,
    /// All share receipts agreed.
    Created,
    /// Creation failed and requires a fresh wallet nonce.
    Failed,
}

/// Public state visible to joined members.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Group {
    /// Wallet derivation nonce.
    pub nonce: Id,
    /// Immutable ordered roster.
    pub wallet: Manifest,
    /// Members who explicitly joined.
    pub joined: Vec<u16>,
    /// Current wallet phase.
    pub status: Status,
    /// Confirmed public key after creation.
    pub public_key: Option<Vec<u8>>,
}

/// One transaction in a wallet's queue.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Transaction {
    /// Wallet ID.
    pub wallet_id: Id,
    /// Immutable inputs.
    pub request: Request,
    /// Distinct participant approvals.
    pub approvals: Vec<Consent>,
    /// Active attempt, if selected for signing.
    pub signing: Option<Signing>,
    /// Verified r, s and recovery parity on success.
    pub signature: Option<Vec<u8>>,
}

/// Notifications and synchronization share the same state messages.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Event {
    /// Preview only, never grants membership.
    Preview(Group),
    /// Membership or creation state changed.
    Group(Group),
    /// All members consented and should start creation.
    Create(Manifest, Vec<Consent>),
    /// Request, approvals, active attempt or result changed.
    Transaction(Transaction),
    /// Initial synchronization finished.
    Synced,
    /// Command or MPC failure.
    Error(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Generate deterministic public fixtures without any production keys.
    fn identity(seed: u8) -> Identity {
        Identity {
            signing: SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes(),
            encryption: [seed; 32],
        }
    }

    /// Roster order is irrelevant, while a new nonce creates an independent wallet.
    #[test]
    fn wallet_namespace() -> Result<()> {
        let a = Manifest::derive(vec![identity(1), identity(2)], 2, [0; 32])?;
        let b = Manifest::derive(vec![identity(2), identity(1)], 2, [0; 32])?;
        let c = Manifest::derive(a.signers.clone(), 2, [1; 32])?;
        assert_eq!(a, b);
        assert_ne!(a.wallet_id, c.wallet_id);
        Ok(())
    }

    /// Login proofs and approvals cannot be reused for different actions or inputs.
    #[test]
    fn scoped_signatures() -> Result<()> {
        let key = SigningKey::from_bytes(&[1; 32]);
        let login = Login::new(identity(1), [4; 32], &key)?;
        login.verify([4; 32])?;
        assert!(login.verify([5; 32]).is_err());
        let wallet = Manifest::derive(vec![identity(1), identity(2)], 2, [0; 32])?;
        let other = Manifest::derive(wallet.signers.clone(), 2, [1; 32])?;
        let i = wallet
            .signers
            .iter()
            .position(|p| p == &identity(1))
            .unwrap() as u16;
        let mut request = Request {
            id: [1; 32],
            digest: [2; 32],
            json: "{}".into(),
        };
        let consent = Consent::new(&wallet, Some(&request), i, &key)?;
        consent.verify(&wallet, Some(&request))?;
        assert!(consent.verify(&wallet, None).is_err());
        assert!(consent.verify(&other, Some(&request)).is_err());
        request.id[0] ^= 1;
        assert!(consent.verify(&wallet, Some(&request)).is_err());
        request.id[0] ^= 1;
        request.digest[0] ^= 1;
        assert!(consent.verify(&wallet, Some(&request)).is_err());
        request.digest[0] ^= 1;
        request.json.push(' ');
        assert!(consent.verify(&wallet, Some(&request)).is_err());
        Ok(())
    }
}
