//! Coordinator scheduling and restart scenarios.
use super::*;
use crate::wallet::tests::ready_wallet;
use protocol::RequestId;

/// Aborting an active MPC attempt releases the next eligible request.
#[tokio::test]
async fn abort_releases_next_request() -> Result<()> {
    let mut database = crate::database::MockDatabase::new();
    database
        .expect_fail_interrupted_creations()
        .once()
        .returning(|| Ok(0));
    let (state, wallet, requests) = ready_wallet()?;
    let id = state.manifest.wallet_id;
    let rows = requests.clone();
    database.expect_get_wallet().returning({
        let state = state.clone();
        move |_| Ok(Some(state.clone()))
    });
    database.expect_get_tx_requests().returning(move |_, ids| {
        Ok(rows
            .iter()
            .filter(|tx| ids.contains(&tx.request.id))
            .cloned()
            .collect())
    });
    let registry = Registry::start(Arc::new(database)).await?;
    let attempt = registry
        .with_wallet_lock(id, async |runtime| {
            *runtime = wallet;
            let attempt = registry
                .schedule_next_mpc_attempt(runtime, &state, &requests)
                .await?
                .unwrap();
            assert!(runtime.signing(RequestId([2; 32])));
            assert!(
                registry
                    .schedule_next_mpc_attempt(runtime, &state, &requests)
                    .await?
                    .is_none()
            );
            Ok(attempt)
        })
        .await?;
    let session = attempt.session.clone();
    registry
        .tasks
        .spawn(registry.clone().monitor_wallet_attempts(id, attempt));
    session.abort().await;
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while !registry
            .with_wallet_lock(id, async |wallet| Ok(wallet.signing(RequestId([3; 32]))))
            .await
            .unwrap()
        {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    registry.shutdown.cancel();
    registry.tasks.close();
    registry.tasks.wait().await;
    assert!(registry.lock_registry_state().wallets.is_empty());
    assert!(registry.lock_registry_state().sessions.is_empty());
    Ok(())
}

/// Holding one wallet lock must not block another wallet or session lookup.
#[tokio::test]
async fn independent_wallets_progress_concurrently() -> Result<()> {
    let mut database = crate::database::MockDatabase::new();
    database
        .expect_fail_interrupted_creations()
        .returning(|| Ok(0));
    let registry = Registry::start(Arc::new(database)).await?;
    registry
        .with_wallet_lock(WalletId([1; 32]), async |_| {
            assert!(registry.session_by_commitment(&[0; 32]).is_err());
            registry
                .with_wallet_lock(WalletId([2; 32]), async |_| Ok(()))
                .await
        })
        .await?;
    assert!(registry.lock_registry_state().wallets.is_empty());
    Ok(())
}

/// Cancellation and a failed snapshot both release the signing key and unused wallet locks.
#[tokio::test]
async fn interrupted_registration_releases_reservations() -> Result<()> {
    let (state, _, _) = ready_wallet()?;
    let signer = state.manifest.signer(0)?;
    let first = WalletId([1; 32]);
    let last = WalletId([2; 32]);
    let mut database = crate::database::MockDatabase::new();
    database
        .expect_fail_interrupted_creations()
        .returning(|| Ok(0));
    database
        .expect_get_joined_wallet_ids()
        .returning(move |_| Ok(vec![last, first]));
    database
        .expect_get_user_snapshot()
        .once()
        .returning(|_| anyhow::bail!("snapshot unavailable"));
    let registry = Registry::start(Arc::new(database)).await?;
    registry
        .with_wallet_lock(last, async |_| {
            let cancellation = CancellationToken::new();
            let login = registry.register_signer(signer, cancellation.clone());
            tokio::pin!(login);
            tokio::select! {
                biased;
                _ = &mut login => panic!("registration bypassed a locked wallet"),
                _ = tokio::task::yield_now() => {}
            }
            assert!(
                registry.lock_registry_state().wallets[&first]
                    .try_lock()
                    .is_err()
            );
            cancellation.cancel();
            assert!(login.await.is_err());
            assert!(!registry.lock_registry_state().wallets.contains_key(&first));
            Ok(())
        })
        .await?;
    let error = registry
        .register_signer(signer, CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "snapshot unavailable");
    let state = registry.lock_registry_state();
    assert!(state.online.is_empty() && state.registering.is_empty() && state.wallets.is_empty());
    Ok(())
}
