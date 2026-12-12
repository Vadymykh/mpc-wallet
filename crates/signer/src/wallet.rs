//! Creates a wallet through CGGMP24 auxiliary and distributed key generation.
//! Stores the encrypted share locally and confirms the shared public key with peers.

use crate::{LocalIdentity, execution_id, storage, transport};
use anyhow::{Context, Result, ensure};
use cggmp24::{
    ExecutionId, KeyShare, PregeneratedPrimes,
    suite::{Secp256k1, SecurityLevel128},
};
use protocol::{CREATION_TIMEOUT, Manifest, Phase, ethereum_address};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::{fs, path::Path, time::Duration};

#[derive(Debug, PartialEq, Eq)]
/// Public result returned after every signer confirms saving its share.
pub struct Wallet {
    /// Shared secp256k1 public key in compressed SEC1 format.
    pub public_key: Vec<u8>,
    /// Ethereum address derived from the shared public key.
    pub address: String,
}

#[derive(Serialize, Deserialize)]
/// Wallet record encrypted and saved on an individual signer.
pub(crate) struct StoredWallet {
    /// Agreed wallet identifier, threshold, and ordered roster.
    pub(crate) manifest: Manifest,
    /// Index at which this signer participated in key generation.
    pub(crate) index: u16,
    /// Local secret share together with the auxiliary material required for signing.
    pub(crate) share: KeyShare<Secp256k1>,
}

impl LocalIdentity {
    /// Runs CGGMP24 auxiliary generation and distributed key generation as a signer in `manifest`.
    /// Encrypts and saves the resulting local share in `directory` using `password`, then returns
    /// the public wallet once all signers confirm they saved their shares.
    ///
    /// Once the wallet ID is reserved locally, retrying requires a fresh manifest with a new ID.
    pub async fn create_wallet(
        &self,
        url: &str,
        manifest: Manifest,
        directory: &Path,
        password: &[u8],
    ) -> Result<Wallet> {
        let config = transport::SessionConfig::creation(&manifest, self)?;
        let index = config.index();
        ensure!(!password.is_empty(), "passphrase must not be empty");
        let commitment = config.commitment();
        let wallet_id = hex::encode(manifest.wallet_id);
        // Reserve the ID before connecting. A retry needs a fresh manifest and execution IDs.
        let attempt_path = directory.join(format!("{wallet_id}.attempt"));
        fs::File::create_new(&attempt_path)
            .with_context(|| format!("reserving wallet attempt {}", attempt_path.display()))?
            .sync_all()?;

        // Generate safe primes off the async executor while the roster connects.
        let primes = tokio::task::spawn_blocking(|| {
            PregeneratedPrimes::<SecurityLevel128>::generate(&mut OsRng)
        });
        tokio::time::timeout(CREATION_TIMEOUT + Duration::from_secs(15), async {
            let mut session = transport::Session::connect(url, &config).await?;
            session.wait_for(Phase::Auxiliary).await?;
            let count = manifest.signers.len() as u16;
            let mut rng = OsRng;
            let auxiliary_id = execution_id(commitment, b"auxiliary");
            // `auxiliary` can be reused for same set of signers
            let auxiliary =
                cggmp24::aux_info_gen(ExecutionId::new(&auxiliary_id), index, count, primes.await?)
                    .start(&mut rng, session.party(Phase::Auxiliary))
                    .await
                    .context("CGGMP24 auxiliary generation failed")?;
            session.auxiliary_complete().await?;
            session.wait_for(Phase::Keygen).await?;

            let keygen_id = execution_id(commitment, b"keygen");
            let core = cggmp24::keygen::<Secp256k1>(ExecutionId::new(&keygen_id), index, count)
                .set_threshold(manifest.threshold)
                .start(&mut rng, session.party(Phase::Keygen))
                .await
                .context("CGGMP24 distributed key generation failed")?;
            let public_key = core.shared_public_key.to_bytes(true).as_ref().to_vec();
            let address = ethereum_address(&public_key)?;
            // The completed share contains private auxiliary material and stays on this device.
            let share = KeyShare::from_parts((core, auxiliary))?;
            // We could store `core` and `auxiliary` separately (and recreate share each time),
            // if we want to be able to reuse `auxiliary` for same set of signers
            // to avoid expensive computations
            storage::save(
                &directory.join(format!("{wallet_id}.share.enc")),
                password,
                b"mpc-wallet share",
                &StoredWallet {
                    manifest: manifest.clone(),
                    index,
                    share,
                },
            )?;
            // Announce storage only after the encrypted share file has been saved.
            session.confirm(Phase::Keygen, &public_key).await?;
            Ok(Wallet {
                public_key,
                address,
            })
        })
        .await
        .context("wallet creation timed out")?
    }
}
