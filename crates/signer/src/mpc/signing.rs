//! Signs a precomputed digest with a selected subset of wallet holders.
//! Loads the local share, runs CGGMP24 signing,
//! and checks that all participants agree on the signature.

use super::{execution_id, session};
use crate::{LocalIdentity, wallet::StoredWallet};
use anyhow::{Context, Result};
use cggmp24::ExecutionId;
use protocol::{MPC_TIMEOUT, Manifest, Phase, SessionPurpose, SigningContext};
use rand::rngs::OsRng;
use std::path::Path;

/// Returns r || s || yParity. Each attempt needs a fresh shared nonce.
pub(crate) async fn sign(
    identity: &LocalIdentity,
    url: &str,
    manifest: &Manifest,
    signing: &SigningContext,
    directory: &Path,
    password: &[u8],
) -> Result<[u8; 65]> {
    let wallet = StoredWallet::load(directory, password, manifest, identity, signing)?;
    let context =
        session::SessionContext::new(manifest, SessionPurpose::Signing(signing.clone()), identity)?;
    let session_index = context.session_index();
    let commitment = context.commitment();
    wallet.reserve_signing(directory, signing.nonce)?;
    tokio::time::timeout(MPC_TIMEOUT, async {
        let mut session = session::Session::connect(url, &context).await?;
        session.wait_for_phase(Phase::Signing).await?;
        let signing_execution_id = execution_id(commitment, b"signing");
        let prehash = cggmp24::PrehashedDataToSign::from_scalar(
            cggmp24::generic_ec::Scalar::from_be_bytes_mod_order(signing.digest.0),
        );
        let signature = cggmp24::signing(
            ExecutionId::new(&signing_execution_id),
            session_index,
            &signing.wallet_indices,
            wallet.share(),
        )
        .sign(&mut OsRng, session.party(Phase::Signing), &prehash)
        .await
        .context("CGGMP24 signing failed")?;
        let mut recoverable_signature = [0; 65];
        signature
            .normalize_s()
            .write_to_slice(&mut recoverable_signature[..64]);
        recoverable_signature[64] = signing.verify(&recoverable_signature[..64])?;
        session
            .confirm_result(Phase::Signing, &recoverable_signature[..64])
            .await?;
        Ok(recoverable_signature)
    })
    .await
    .context("signing timed out")?
}
