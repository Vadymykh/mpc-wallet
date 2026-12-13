//! Challenge responses and signed wallet and transaction approvals.
mod consent;
mod login;
mod session;

pub use consent::{Consent, ConsentScope};
pub use login::Login;
pub use session::SessionAuthentication;

use crate::Identity;
use anyhow::Result;
use ed25519_dalek::{Signature, VerifyingKey};

/// Check an Ed25519 signature against the enrolled identity.
pub(crate) fn verify(identity: &Identity, bytes: &[u8], signature: &[u8]) -> Result<()> {
    VerifyingKey::from_bytes(&identity.signing)?
        .verify_strict(bytes, &Signature::from_slice(signature)?)?;
    Ok(())
}
