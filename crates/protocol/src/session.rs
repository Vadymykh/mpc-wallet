//! Resolve the participants and commitment for an MPC session.

use crate::{Identity, Manifest, SigningContext, WalletId};
use anyhow::Result;
use serde::{Deserialize, Serialize};

/// Operation authenticated by all participants in an MPC session.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SessionPurpose {
    /// Generate a wallet with all manifest members.
    Creation,
    /// Sign a digest with the selected quorum.
    Signing(SigningContext),
}

impl SessionPurpose {
    /// List the identities expected to authenticate, in session order.
    pub fn signers(&self, manifest: &Manifest) -> Result<Vec<Identity>> {
        match self {
            Self::Creation => {
                manifest.validate()?;
                Ok(manifest.signers.clone())
            }
            Self::Signing(signing) => signing.signers(manifest),
        }
    }

    /// Bind relay traffic to the wallet and any specific signing attempt.
    pub fn commitment(&self, wallet_id: WalletId) -> Result<[u8; 32]> {
        match self {
            Self::Creation => Ok(wallet_id.0),
            Self::Signing(signing) => signing.commitment(wallet_id),
        }
    }
}
