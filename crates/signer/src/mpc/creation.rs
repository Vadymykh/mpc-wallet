//! Creates a wallet through CGGMP24 auxiliary and distributed key generation.
//! Stores the encrypted share locally and confirms the shared public key with peers.

use super::{execution_id, session};
use crate::{LocalIdentity, PublicWallet, wallet::StoredWallet};
use anyhow::{Context, Result};
use cggmp24::{
    ExecutionId, KeyShare, PregeneratedPrimes,
    backend::Integer,
    suite::{Secp256k1, SecurityLevel, SecurityLevel128},
};
use protocol::{MPC_TIMEOUT, Manifest, Phase, SessionPurpose, ethereum_address};
use rand::rngs::OsRng;
use std::{path::Path, time::Duration};

/// Runs CGGMP24 auxiliary generation and distributed key generation as a signer in `manifest`.
/// Encrypts and saves the resulting local share in `directory` using `password`, then returns
/// the public wallet once all signers confirm they saved their shares.
///
/// Once the wallet ID is reserved locally, retrying requires a fresh manifest with a new ID.
pub(crate) async fn create_wallet(
    identity: &LocalIdentity,
    url: &str,
    manifest: Manifest,
    directory: &Path,
    password: &[u8],
) -> Result<PublicWallet> {
    let context = session::SessionContext::new(&manifest, SessionPurpose::Creation, identity)?;
    // Creation uses all wallet signers in key generation order.
    let wallet_index = context.session_index();
    let commitment = context.commitment();
    StoredWallet::reserve_creation(directory, manifest.wallet_id, password)?;

    // Start all four independent searches before connecting to the coordinator.
    let searches = [(); 4].map(|_| tokio::task::spawn_blocking(generate_safe_prime));
    tokio::time::timeout(MPC_TIMEOUT + Duration::from_secs(15), async {
        let mut session = session::Session::connect(url, &context).await?;
        session.wait_for_phase(Phase::Auxiliary).await?;
        let [first, second, third, fourth] = searches;
        let (a, b, c, d) =
            tokio::try_join!(first, second, third, fourth).context("safe prime worker failed")?;
        let primes = PregeneratedPrimes::<SecurityLevel128>::try_from([a?, b?, c?, d?])
            .map_err(|_| anyhow::anyhow!("invalid CGGMP24 prime set"))?;
        let signer_count = manifest.signers.len() as u16;
        let mut rng = OsRng;
        let auxiliary_execution_id = execution_id(commitment, b"auxiliary");
        // Generate fresh auxiliary material for this wallet’s signer roster.
        // `auxiliary` can be reused for same set of signers
        let auxiliary = cggmp24::aux_info_gen(
            ExecutionId::new(&auxiliary_execution_id),
            wallet_index,
            signer_count,
            primes,
        )
        .start(&mut rng, session.party(Phase::Auxiliary))
        .await
        .context("CGGMP24 auxiliary generation failed")?;
        session.auxiliary_complete().await?;
        session.wait_for_phase(Phase::Keygen).await?;

        let keygen_execution_id = execution_id(commitment, b"keygen");
        let core = cggmp24::keygen::<Secp256k1>(
            ExecutionId::new(&keygen_execution_id),
            wallet_index,
            signer_count,
        )
        .set_threshold(manifest.threshold)
        .start(&mut rng, session.party(Phase::Keygen))
        .await
        .context("CGGMP24 distributed key generation failed")?;
        let public_key = core.shared_public_key.to_bytes(true).as_ref().to_vec();
        let address = ethereum_address(&public_key)?;
        // The completed share contains private auxiliary material and stays on this device.
        let share = KeyShare::from_parts((core, auxiliary))?;
        StoredWallet::save(directory, password, manifest.clone(), wallet_index, share)?;
        // Announce storage only after the encrypted share file has been saved.
        session.confirm_result(Phase::Keygen, &public_key).await?;
        Ok(PublicWallet {
            public_key,
            address,
        })
    })
    .await
    .context("wallet creation timed out")?
}

/// Generate one fresh safe prime using independent OS randomness on a blocking thread.
fn generate_safe_prime() -> Result<Integer> {
    Integer::generate_safe_prime(&mut OsRng, SecurityLevel128::RSA_PRIME_BITLEN)
        .map_err(|_| anyhow::anyhow!("safe prime generation failed"))
}
