//! Client-side CGGMP24 wallet creation and local key-share handling.

mod storage;
mod transport;

use anyhow::{Context, Result, ensure};
use cggmp24::{
    ExecutionId, KeyShare, PregeneratedPrimes,
    suite::{Secp256k1, SecurityLevel128},
};
use ed25519_dalek::SigningKey;
use hpke::{Deserializable, Kem, Serializable, kem::X25519HkdfSha256};
use protocol::{CREATION_TIMEOUT, Identity, Manifest, Phase, ethereum_address};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::{fs, path::Path, time::Duration};
use zeroize::{Zeroize, ZeroizeOnDrop};

type Encryption = X25519HkdfSha256;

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
    signing: SigningKey,
    /// Private HPKE recipient key used to open messages addressed to this signer.
    encryption: <Encryption as Kem>::PrivateKey,
}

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
struct StoredWallet {
    /// Agreed wallet identifier, threshold, and ordered roster.
    manifest: Manifest,
    /// Index at which this signer participated in key generation.
    index: u16,
    /// Local secret share together with the auxiliary material required for signing.
    share: KeyShare<Secp256k1>,
}

pub struct SignRequest<'a> {
    /// Wallet configuration that must match the locally stored share.
    pub manifest: &'a Manifest,
    /// Shared session nonce. Use a fresh value for every attempt, including retries.
    pub nonce: [u8; 32],
    /// Exactly the threshold number of distinct wallet roster indices in signing order.
    pub participants: Vec<u16>,
    /// Prepared signing preimage, hashed once with Keccak-256.
    pub bytes: &'a [u8],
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

    /// Returns r || s || yParity. Each attempt needs a fresh shared nonce.
    pub async fn sign(
        &self,
        url: &str,
        request: SignRequest<'_>,
        directory: &Path,
        password: &[u8],
    ) -> Result<[u8; 65]> {
        use sha3::{Digest, Keccak256};
        let id = hex::encode(request.manifest.wallet_id);
        let StoredWallet {
            manifest,
            index,
            share,
        } = storage::load(
            &directory.join(format!("{id}.share.enc")),
            password,
            b"mpc-wallet share",
        )?;
        ensure!(
            &manifest == request.manifest && manifest.signer(index)? == &self.public(),
            "wallet or identity mismatch"
        );
        let hash = Keccak256::new_with_prefix(request.bytes);
        let signing = protocol::Signing {
            nonce: request.nonce,
            participants: request.participants,
            public_key: share
                .core
                .shared_public_key
                .to_bytes(true)
                .as_ref()
                .to_vec(),
            digest: hash.clone().finalize().into(),
        };
        let roster = signing.roster(&manifest)?;
        let position = signing
            .participants
            .iter()
            .position(|&i| i == index)
            .context("local signer not selected")? as u16;
        let commitment = signing.commitment(&manifest)?;
        fs::File::create_new(directory.join(format!("{id}.{}.sign", hex::encode(signing.nonce))))
            .context("reserving signing attempt (use a fresh nonce for retries)")?
            .sync_all()?;
        tokio::time::timeout(CREATION_TIMEOUT, async {
            let mut session = transport::Session::connect(
                url,
                &roster,
                Some((manifest, signing.clone())),
                commitment,
                position,
                self,
            )
            .await?;
            session.wait_for(Phase::Signing).await?;
            let eid = execution_id(commitment, b"signing");
            let data = cggmp24::DataToSign::from_different_digest(hash);
            let signature = cggmp24::signing(
                ExecutionId::new(&eid),
                position,
                &signing.participants,
                &share,
            )
            .sign(&mut OsRng, session.party(Phase::Signing), &data)
            .await
            .context("CGGMP24 signing failed")?;
            let mut output = [0; 65];
            signature.normalize_s().write_to_slice(&mut output[..64]);
            output[64] = signing.verify(&output[..64])?;
            session.confirm(Phase::Signing, &output[..64]).await?;
            Ok(output)
        })
        .await
        .context("signing timed out")?
    }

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
        manifest.validate()?;
        let index = manifest
            .signers
            .iter()
            .position(|identity| *identity == self.public())
            .context("local identity is absent from the wallet roster")? as u16;
        ensure!(!password.is_empty(), "passphrase must not be empty");
        let commitment = manifest.commitment()?;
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
            let mut session =
                transport::Session::connect(url, &manifest, None, commitment, index, self).await?;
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

/// Gives all signers the same identifier for a phase while separating the two protocols.
fn execution_id(commitment: [u8; 32], phase: &[u8]) -> Vec<u8> {
    [b"mpc-wallet/v1/".as_slice(), phase, &commitment].concat()
}
