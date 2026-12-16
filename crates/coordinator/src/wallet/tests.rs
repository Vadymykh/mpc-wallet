use super::*;
use TransactionStatus::{Pending, Signing};
use protocol::{
    Identity, Prehash, RequestId, VERSION,
    workflow::{Consent, SigningRequest, TransactionState},
};
use protocol::{WalletId, workflow::TransactionStatus};

/// Disconnecting retains approvals while removing readiness from every request.
#[test]
fn disconnect_requires_fresh_readiness() -> Result<()> {
    let mut wallet = wallet_with_two_ready_requests(WalletId([1; 32]))?;
    let identity = wallet.manifest.signer(0)?.clone();
    let updates = wallet.disconnect(&identity);
    assert_eq!(updates.len(), 2);
    assert!(updates.iter().all(|event| matches!(event, Event::Transaction(tx) if tx.ready == [1].into() && tx.approvals.len()==2)));
    assert!(wallet.disconnect(&identity).is_empty());
    assert!(wallet.next_attempt().is_none());
    for entry in &wallet.queue {
        assert_eq!(entry.transaction().approvals.len(), 2);
        assert_eq!(entry.plan_signing(1, &[]).unwrap().wallet_indices, vec![1]);
    }
    Ok(())
}

/// A request without a ready quorum does not block the rest of the queue.
#[test]
fn skips_unready_request() -> Result<()> {
    let mut wallet = wallet_with_two_ready_requests(WalletId([1; 32]))?;
    wallet.queue[0].disconnect(0);
    let attempt = wallet.next_attempt().expect("second request is ready");
    let Event::Transaction(TransactionState {
        status: Signing(signing),
        ..
    }) = wallet.start_attempt(attempt)
    else {
        panic!("expected signing attempt");
    };
    assert_eq!(signing.digest, wallet.queue[1].transaction().request.digest);
    assert_eq!(signing.wallet_indices, vec![0, 1]);
    assert!(matches!(wallet.queue[0].transaction().status, Pending));
    Ok(())
}

/// Build a created wallet with two fully approved transactions in arrival order.
pub(crate) fn wallet_with_two_ready_requests(wallet_id: WalletId) -> Result<Wallet> {
    let manifest = test_manifest(wallet_id);
    let queue = [2, 3]
        .into_iter()
        .map(|seed| {
            let mut entry = QueuedTransaction::new(
                wallet_id,
                SigningRequest {
                    id: RequestId([seed; 32]),
                    digest: Prehash([seed; 32]),
                    json: "{}".into(),
                },
            );
            for wallet_index in 0..2 {
                entry.record_approval(Consent {
                    wallet_index,
                    signature: vec![],
                })?;
            }
            Ok(entry)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Wallet {
        manifest,
        nonce: [0; 32],

        status: WalletStatus::Created {
            public_key: hex::decode(
                "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            )?,
        },

        creation_consents: (0..2)
            .map(|wallet_index| Consent {
                wallet_index,
                signature: vec![],
            })
            .collect(),
        ready_members: HashSet::new(),
        queue,
    })
}

/// A failed attempt keeps signed approvals but clears the entire ready quorum.
#[test]
fn failed_signing_requires_every_approver_to_be_ready_again() -> Result<()> {
    let mut wallet = wallet_with_two_ready_requests(WalletId([1; 32]))?;
    let attempt = wallet.next_attempt().unwrap();
    wallet.start_attempt(attempt);
    wallet.finish_attempt(None);
    let first = &mut wallet.queue[0];
    let approvals = first.transaction().approvals.clone();
    assert_eq!(approvals.len(), 2);
    for approval in approvals {
        assert!(first.plan_signing(2, &[]).is_none());
        first.record_approval(approval)?;
    }
    assert_eq!(first.transaction().approvals.len(), 2);
    assert!(matches!(
        wallet.next_attempt(),
        Some(Attempt::Signing { queue_index: 0, .. })
    ));
    Ok(())
}

/// Rejoining restores readiness without changing membership or consent order.
#[test]
fn rejoin_preserves_first_consent_order() -> Result<()> {
    let manifest = test_manifest(WalletId([1; 32]));
    let first = manifest.signer(1)?.clone();
    let mut wallet = Wallet::new(manifest, [0; 32]);
    let join = |wallet_index| Consent {
        wallet_index,
        signature: vec![],
    };
    wallet.join(join(1));
    wallet.disconnect(&first);
    wallet.join(join(0));
    assert!(wallet.next_attempt().is_none());
    let Event::WalletUpdated(snapshot) = wallet.join(join(1)) else {
        panic!("expected membership update");
    };
    assert_eq!(snapshot.joined, [1, 0]);
    assert_eq!(
        wallet.members().collect::<Vec<_>>(),
        [&first, wallet.manifest.signer(0)?]
    );
    assert!(matches!(wallet.next_attempt(), Some(Attempt::Creation)));
    Ok(())
}

/// Two signers with RFC 8032 public test keys.
fn test_manifest(wallet_id: WalletId) -> Manifest {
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
    Manifest {
        version: VERSION,
        wallet_id,
        threshold: 2,
        signers,
    }
}
