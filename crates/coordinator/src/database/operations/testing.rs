//! Shared fixtures for PostgreSQL operation tests.
use anyhow::Result;
use protocol::{Identity, Manifest};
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
    let nonce = [sequence; 32];
    let manifest = Manifest::derive(signers.to_vec(), 2, nonce)?;
    sqlx::query(
        "INSERT INTO wallets (id, protocol_version, nonce, threshold, created_at)
         VALUES ($1, $2, $3, 2, to_timestamp($4))",
    )
    .bind(manifest.wallet_id.0)
    .bind(i16::from(manifest.version))
    .bind(nonce)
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
