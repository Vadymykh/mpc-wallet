//! Signs a precomputed digest with a selected subset of wallet holders.
//! Loads the local share, runs CGGMP24 signing,
//! and checks that all participants agree on the signature.

use crate::{LocalIdentity, execution_id, storage, transport, wallet::StoredWallet};
use anyhow::{Context, Result, ensure};
use cggmp24::ExecutionId;
use protocol::{CREATION_TIMEOUT, Manifest, Phase};
use rand::rngs::OsRng;
use std::{fs, path::Path};

/// Inputs agreed on by the participants in one signing attempt.
pub struct SignRequest<'a> {
    /// Wallet configuration that must match the locally stored share.
    pub manifest: &'a Manifest,
    /// Shared session nonce. Use a fresh value for every attempt, including retries.
    pub nonce: [u8; 32],
    /// Exactly the threshold number of distinct wallet roster indices in signing order.
    pub participants: Vec<u16>,
    /// Caller-provided digest to sign without further hashing.
    pub digest: [u8; 32],
}

impl LocalIdentity {
    /// Returns r || s || yParity. Each attempt needs a fresh shared nonce.
    pub async fn sign(
        &self,
        url: &str,
        request: SignRequest<'_>,
        directory: &Path,
        password: &[u8],
    ) -> Result<[u8; 65]> {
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
        let signing = protocol::Signing {
            nonce: request.nonce,
            participants: request.participants,
            public_key: share
                .core
                .shared_public_key
                .to_bytes(true)
                .as_ref()
                .to_vec(),
            digest: request.digest,
        };
        let config = transport::SessionConfig::signing(&manifest, &signing, self)?;
        let position = config.index();
        let commitment = config.commitment();
        fs::File::create_new(directory.join(format!("{id}.{}.sign", hex::encode(signing.nonce))))
            .context("reserving signing attempt (use a fresh nonce for retries)")?
            .sync_all()?;
        tokio::time::timeout(CREATION_TIMEOUT, async {
            let mut session = transport::Session::connect(url, &config).await?;
            session.wait_for(Phase::Signing).await?;
            let eid = execution_id(commitment, b"signing");
            let data = cggmp24::PrehashedDataToSign::from_scalar(
                cggmp24::generic_ec::Scalar::from_be_bytes_mod_order(signing.digest),
            );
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
}
