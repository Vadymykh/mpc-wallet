//! Reconstruct wallet state from stored configuration and membership.
use crate::database::tables::{wallet_signers, wallets};
use anyhow::{Result, bail, ensure};
use protocol::{
    Identity, Manifest, WalletId,
    workflow::{WalletState, WalletStatus},
};

/// Restore manifest order and first-join order independently.
pub(in crate::database) fn assemble_wallet(
    wallet: wallets::WalletRow,
    roster: Vec<wallet_signers::SignerRow>,
) -> Result<WalletState> {
    let mut signers = Vec::with_capacity(roster.len());
    let mut joins = Vec::new();
    for signer in roster {
        ensure!(
            usize::try_from(signer.signer_index)? == signers.len(),
            "non-contiguous signer indices"
        );
        signers.push(Identity {
            signing: signer.signing_key,
            encryption: signer.encryption_key,
        });
        if let Some(order) = signer.join_order {
            joins.push((order, u16::try_from(signer.signer_index)?));
        }
    }
    joins.sort_unstable();

    let manifest = Manifest {
        version: wallet.protocol_version.try_into()?,
        wallet_id: WalletId(wallet.id),
        threshold: wallet.threshold.try_into()?,
        signers,
    };
    manifest.verify_derivation(wallet.nonce)?;

    Ok(WalletState {
        nonce: wallet.nonce,
        manifest,
        joined: joins.into_iter().map(|(_, index)| index).collect(),
        status: WalletStatus::try_from(&wallet)?,
    })
}

impl TryFrom<&wallets::WalletRow> for WalletStatus {
    type Error = anyhow::Error;

    /// Only a completed wallet may have a public key.
    fn try_from(wallet: &wallets::WalletRow) -> Result<Self> {
        match (wallet.status.as_str(), &wallet.public_key) {
            ("pending", None) => Ok(Self::Pending),
            ("creating", None) => Ok(Self::Creating),
            ("created", Some(key)) => Ok(Self::Created {
                public_key: key.to_vec(),
            }),
            ("failed", None) => Ok(Self::Failed),
            _ => bail!("invalid wallet status or public key"),
        }
    }
}
