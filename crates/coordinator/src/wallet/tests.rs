//! Scheduling uses committed approval order and current connection readiness.
use super::*;
use anyhow::Result;
use protocol::{
    Identity, Manifest, Prehash,
    workflow::{Consent, SigningRequest},
};

/// Two persisted requests with a fully ready quorum in reverse connection order.
pub(crate) fn ready_wallet() -> Result<(WalletState, WalletRuntime, Vec<TransactionState>)> {
    let manifest = test_manifest()?;
    let mut wallet = WalletRuntime::default();
    let requests = [2, 3]
        .into_iter()
        .map(|seed| {
            let id = RequestId([seed; 32]);
            wallet.signing_ready.insert(id, [1, 0].into());
            TransactionState {
                wallet_id: manifest.wallet_id,
                request: SigningRequest {
                    id,
                    digest: Prehash([seed; 32]),
                    json: "{}".into(),
                },
                approvals: [0, 1]
                    .map(|wallet_index| Consent {
                        wallet_index,
                        signature: vec![],
                    })
                    .to_vec(),
                ready: Default::default(),
                status: TransactionStatus::Pending,
            }
        })
        .collect();
    let state = WalletState {
        manifest,
        joined: vec![0, 1],
        status: WalletStatus::Created {
            public_key: hex::decode(
                "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            )?,
        },
    };
    Ok((state, wallet, requests))
}

/// Losing all connections clears readiness but preserves the attempt until completion.
#[test]
fn disconnect_requires_fresh_readiness() -> Result<()> {
    let (state, mut wallet, mut requests) = ready_wallet()?;
    wallet.active = wallet.plan_mpc_attempt(&state, &requests);
    assert_eq!(wallet.clear_signer_readiness(0).len(), 2);
    assert!(wallet.clear_signer_readiness(0).is_empty());
    wallet.clear_signer_readiness(1);
    assert_eq!(wallet.signing_ready.len(), 1);
    wallet.update_tx_connection_state(&mut requests[0]);
    assert!(requests[0].ready.is_empty());
    assert!(matches!(requests[0].status, TransactionStatus::Signing(_)));
    assert!(wallet.plan_mpc_attempt(&state, &requests).is_none());
    Ok(())
}

/// Skip a request without quorum and select signers in approval order.
#[test]
fn skips_unready_request() -> Result<()> {
    let (state, mut wallet, requests) = ready_wallet()?;
    wallet.signing_ready.remove(&requests[0].request.id);
    let Some(Attempt::Signing {
        transaction_id,
        context,
    }) = wallet.plan_mpc_attempt(&state, &requests)
    else {
        panic!("expected signing")
    };
    assert_eq!(transaction_id, requests[1].request.id);
    assert_eq!(context.wallet_indices, vec![0, 1]);
    wallet.clear_signer_readiness(0);
    assert!(wallet.plan_mpc_attempt(&state, &requests).is_none());
    wallet.clear_signer_readiness(1);
    assert!(wallet.idle());
    Ok(())
}
/// Two signers with RFC 8032 public test keys.
fn test_manifest() -> Result<Manifest> {
    let keys = [
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    ];
    let signers = keys
        .iter()
        .enumerate()
        .map(|(wallet_index, key)| Identity {
            signing: hex::decode(key).unwrap().try_into().unwrap(),
            encryption: [wallet_index as u8; 32],
        })
        .collect();
    Manifest::derive(signers, 2, [0; 32])
}
