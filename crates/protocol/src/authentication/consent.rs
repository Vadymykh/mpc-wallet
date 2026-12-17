//! Wallet creation and transaction approvals.
use super::verify;
use crate::{Manifest, workflow::SigningRequest};
use anyhow::Result;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};

/// Signed consent to create a wallet or sign a specific transaction.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Consent {
    /// Position in the canonical wallet signer list.
    pub wallet_index: u16,
    /// Ed25519 signature of the scoped action.
    pub signature: Vec<u8>,
}

/// Action reviewed by the signer before an MPC attempt is scheduled.
#[derive(Clone, Copy, Debug)]
pub enum ConsentScope<'a> {
    /// Join the wallet and participate in creation.
    JoinWallet,
    /// Approve the exact transaction request.
    ApproveTransaction(&'a SigningRequest),
}

impl Consent {
    /// Sign only the exact configuration and request reviewed locally.
    pub fn new(
        manifest: &Manifest,
        scope: ConsentScope<'_>,
        wallet_index: u16,
        key: &SigningKey,
    ) -> Result<Self> {
        Ok(Self {
            wallet_index,
            signature: key.sign(&scope.transcript(manifest)?).to_vec(),
        })
    }

    /// Check the approval against the pinned manifest.
    pub fn verify(&self, manifest: &Manifest, scope: ConsentScope<'_>) -> Result<()> {
        verify(
            manifest.signer(self.wallet_index)?,
            &scope.transcript(manifest)?,
            &self.signature,
        )
    }
}

impl ConsentScope<'_> {
    /// Bind the action to the wallet, retaining the v1 JSON null for membership.
    fn transcript(self, manifest: &Manifest) -> Result<Vec<u8>> {
        manifest.validate()?;
        let wallet_id = manifest.wallet_id;
        Ok(match self {
            Self::JoinWallet => serde_json::to_vec(&("mpc-wallet/v1/join-wallet", wallet_id, ()))?,
            Self::ApproveTransaction(request) => {
                serde_json::to_vec(&("mpc-wallet/v1/approve-transaction", wallet_id, request))?
            }
        })
    }
}
