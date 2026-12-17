//! Shared fixtures for PostgreSQL operation tests.
use anyhow::Result;
use protocol::{Identity, Manifest, Prehash, RequestId, WalletId, workflow::SigningRequest};
use sqlx::PgPool;

/// Seed two public test identities and record membership in the supplied order.
pub(super) async fn seed_wallet(pool: &PgPool, sequence: u8, joined: &[u16]) -> Result<Manifest> {
    let keys = [
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    ];
    let signers = keys.map(|key| {
        let signing: [u8; 32] = hex::decode(key).unwrap().try_into().unwrap();
        Identity {
            signing,
            encryption: [signing[0]; 32],
        }
    });

    let manifest = Manifest::derive(signers.to_vec(), 2, [sequence; 32])?;
    sqlx::query(
        "INSERT INTO wallets (id, protocol_version, nonce, threshold, created_at)
         VALUES ($1, $2, $3, 2, to_timestamp($4))",
    )
    .bind(manifest.wallet_id.0)
    .bind(i16::from(manifest.version))
    .bind(manifest.nonce)
    .bind(f64::from(sequence))
    .execute(pool)
    .await?;

    for (index, signer) in manifest.signers.iter().enumerate() {
        let index = u16::try_from(index)?;
        let order = joined
            .iter()
            .position(|&member| member == index)
            .map(i16::try_from)
            .transpose()?;
        sqlx::query(
            "INSERT INTO wallet_signers
                (wallet_id, signer_index, signing_key, encryption_key, join_order, joined_at, join_signature)
             VALUES ($1, $2, $3, $4, $5, CASE WHEN $5::smallint IS NOT NULL THEN now() END, $6)",
        )
        .bind(manifest.wallet_id.0)
        .bind(i16::try_from(index)?)
        .bind(signer.signing)
        .bind(signer.encryption)
        .bind(order)
        .bind(order.map(|_| [0u8; 64]))
        .execute(pool)
        .await?;
    }
    Ok(manifest)
}

/// Seed a completed wallet whose second signer joined first.
pub(super) async fn seed_completed_wallet(
    pool: &PgPool,
    sequence: u8,
    public_key: [u8; 33],
) -> Result<Manifest> {
    let manifest = seed_wallet(pool, sequence, &[1, 0]).await?;
    sqlx::query("UPDATE wallets SET status = 'created', public_key = $1 WHERE id = $2")
        .bind(public_key)
        .bind(manifest.wallet_id.0)
        .execute(pool)
        .await?;
    Ok(manifest)
}

/// Queue a request with ordered fixture approvals and an optional final signature.
pub(super) async fn seed_request(
    pool: &PgPool,
    wallet: WalletId,
    id: u8,
    approvers: &[i16],
    signature: Option<[u8; 65]>,
) -> Result<SigningRequest> {
    let request = SigningRequest {
        id: RequestId([id; 32]),
        digest: Prehash([id.wrapping_add(1); 32]),
        json: r#"{ "amount": 42 }"#.into(),
    };
    sqlx::query(
        "INSERT INTO signing_requests (wallet_id, id, digest, payload, signature, signed_at)
         VALUES ($1, $2, $3, $4, $5, CASE WHEN $5::bytea IS NOT NULL THEN now() END)",
    )
    .bind(wallet.0)
    .bind(request.id.0)
    .bind(request.digest.0)
    .bind(&request.json)
    .bind(signature)
    .execute(pool)
    .await?;

    for (order, &signer) in approvers.iter().enumerate() {
        sqlx::query(
            "INSERT INTO signing_approvals (wallet_id, request_id, signer_index, approval_order, signature)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(wallet.0)
        .bind(request.id.0)
        .bind(signer)
        .bind(i16::try_from(order)?)
        .bind([u8::try_from(signer)?; 64])
        .execute(pool)
        .await?;
    }
    Ok(request)
}

/// Build a 2-of-3 manifest and valid join consents in canonical signer order.
pub(super) fn creation_invitation() -> Result<(Manifest, Vec<protocol::workflow::Consent>)> {
    use ed25519_dalek::SigningKey;
    use protocol::workflow::{Consent, ConsentScope};

    let mut keys = [1, 2, 3].map(|seed| SigningKey::from_bytes(&[seed; 32]));
    keys.sort_by_key(|key| key.verifying_key().to_bytes());
    let identities = keys
        .iter()
        .enumerate()
        .map(|(index, key)| Identity {
            signing: key.verifying_key().to_bytes(),
            encryption: [index as u8 + 1; 32],
        })
        .collect();
    let manifest = Manifest::derive(identities, 2, [1; 32])?;
    let consents = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            Consent::new(&manifest, ConsentScope::JoinWallet, index.try_into()?, key)
        })
        .collect::<Result<_>>()?;
    Ok((manifest, consents))
}
