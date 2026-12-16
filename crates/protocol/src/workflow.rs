//! Authenticated wallet membership and transaction approval messages.
pub use crate::authentication::{Consent, ConsentScope, Login};
use crate::{Manifest, Prehash, RequestId, SigningContext, WalletId};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

/// Operations on the persistent authenticated connection.
#[derive(Serialize, Deserialize)]
pub enum Command {
    /// Preview a wallet by ID without subscribing.
    InspectWallet(WalletId),
    /// Initialize or explicitly join the exact reviewed wallet.
    JoinWallet {
        /// Public uniqueness input.
        nonce: [u8; 32],
        /// Canonical configuration.
        manifest: Manifest,
        /// Signed consent to join. Sending this command signals readiness for creation.
        consent: Consent,
    },
    /// Prepare and approve atomically, or approve the same immutable request.
    ApproveTransaction {
        /// Wallet that owns the request.
        wallet_id: WalletId,
        /// Full reviewed inputs.
        request: SigningRequest,
        /// Signed approval retained across reconnects. Sending this command renews readiness.
        consent: Consent,
    },
}

/// Current creation lifecycle.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum WalletStatus {
    /// Waiting for every member to join and be ready.
    Pending,
    /// Creation is underway, from session setup through share storage confirmations.
    Creating,
    /// All share receipts agreed on this wallet key.
    Created {
        /// Public key confirmed by every signer.
        public_key: Vec<u8>,
    },
    /// Creation failed and requires a fresh wallet nonce.
    Failed,
}

/// Wallet state available to all listed signers, including those previewing before joining.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WalletState {
    /// Wallet derivation nonce.
    pub nonce: [u8; 32],
    /// Immutable wallet configuration, including the signer order.
    pub manifest: Manifest,
    /// Indices into `manifest.signers` of signers who consented to join this wallet.
    /// Membership persists across disconnects and does not imply readiness for creation.
    pub joined: Vec<u16>,
    /// Current wallet phase.
    pub status: WalletStatus,
}

/// One transaction in a wallet's queue.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransactionState {
    /// Wallet ID.
    pub wallet_id: WalletId,
    /// Immutable inputs.
    pub request: SigningRequest,
    /// Distinct participant approvals.
    pub approvals: Vec<Consent>,
    /// Approvers currently available on an authenticated connection.
    pub ready: std::collections::BTreeSet<u16>,
    /// Current signing progress.
    pub status: TransactionStatus,
}

/// A queued request can have at most one active attempt or one final signature.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum TransactionStatus {
    /// Awaiting a ready quorum or an idle wallet.
    Pending,
    /// Selected participants are signing this attempt.
    Signing(SigningContext),
    /// Verified r, s and Ethereum recovery parity.
    Signed(Vec<u8>),
}

/// Notifications and synchronization share the same state messages.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Event {
    /// Preview only, never grants membership.
    Preview(WalletState),
    /// Wallet snapshot or update to membership or creation status.
    WalletUpdated(WalletState),
    /// All members consented and should start creation.
    Create(Manifest, Vec<Consent>),
    /// Transaction snapshot or update, including approvals and signing status.
    Transaction(TransactionState),
    /// Initial synchronization finished.
    Synced,
    /// Command or MPC failure.
    Error(String),
}

/// Immutable inputs for a single authorization.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SigningRequest {
    /// Random client-generated request ID.
    pub id: RequestId,
    /// Exact prehash provided to CGGMP24.
    pub digest: Prehash,
    /// The approval covers this exact JSON string. The wallet signs only the digest.
    /// Validation does not check that the JSON describes the digest.
    pub json: String,
}

impl SigningRequest {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;
    use ed25519_dalek::SigningKey;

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

    /// Version 1 approvals sign the request fields in this exact order and encoding.
    #[test]
    fn signing_request_preserves_v1_bytes() -> Result<()> {
        let request = SigningRequest {
            id: RequestId([1; 32]),
            digest: Prehash([2; 32]),
            json: "{}".into(),
        };
        let id = serde_json::to_string(&[1u8; 32])?;
        let digest = serde_json::to_string(&[2u8; 32])?;
        let original = format!(r#"{{"id":{id},"digest":{digest},"json":"{{}}"}}"#);
        assert_eq!(serde_json::to_string(&request)?, original);
        assert_eq!(serde_json::from_str::<SigningRequest>(&original)?, request);
        Ok(())
    }

    /// Login proofs and approvals cannot be reused for different actions or inputs.
    #[test]
    fn scoped_signatures() -> Result<()> {
        let key = SigningKey::from_bytes(&[1; 32]);
        let login = Login::new(identity(1), [4; 32], &key)?;
        login.verify([4; 32])?;
        assert!(login.verify([5; 32]).is_err());
        let manifest = Manifest::derive(vec![identity(1), identity(2)], 2, [0; 32])?;
        let other = Manifest::derive(manifest.signers.clone(), 2, [1; 32])?;
        let wallet_index = identity(1).index_in(&manifest.signers)?;
        let request = SigningRequest {
            id: RequestId([1; 32]),
            digest: Prehash([2; 32]),
            json: "{}".into(),
        };
        let membership = Consent::new(&manifest, ConsentScope::JoinWallet, wallet_index, &key)?;
        membership.verify(&manifest, ConsentScope::JoinWallet)?;
        assert!(
            membership
                .verify(&manifest, ConsentScope::ApproveTransaction(&request))
                .is_err()
        );

        let consent = Consent::new(
            &manifest,
            ConsentScope::ApproveTransaction(&request),
            wallet_index,
            &key,
        )?;
        consent.verify(&manifest, ConsentScope::ApproveTransaction(&request))?;
        assert!(consent.verify(&manifest, ConsentScope::JoinWallet).is_err());
        assert!(
            consent
                .verify(&other, ConsentScope::ApproveTransaction(&request))
                .is_err()
        );
        let mut changed = request.clone();
        changed.id = RequestId([3; 32]);
        assert!(
            consent
                .verify(&manifest, ConsentScope::ApproveTransaction(&changed))
                .is_err()
        );

        let mut changed = request.clone();
        changed.digest = Prehash([4; 32]);
        assert!(
            consent
                .verify(&manifest, ConsentScope::ApproveTransaction(&changed))
                .is_err()
        );

        let mut changed = request;
        changed.json.push(' ');
        assert!(
            consent
                .verify(&manifest, ConsentScope::ApproveTransaction(&changed))
                .is_err()
        );
        Ok(())
    }
}
