//! Ordered wallet rosters and membership.
use protocol::{Identity, Manifest, WalletId, workflow::Consent};
use sqlx::PgConnection;

/// Public identity and membership of one invited signer.
#[derive(sqlx::FromRow)]
pub(crate) struct SignerRow {
    /// Wallet containing this signer.
    pub wallet_id: [u8; 32],
    /// Position in the canonical manifest.
    pub signer_index: i16,
    /// Ed25519 verification key.
    pub signing_key: [u8; 32],
    /// X25519 encryption key.
    pub encryption_key: [u8; 32],
    /// First consent position, absent until the signer joins.
    pub join_order: Option<i16>,
}

/// Identify explicit joins for the authenticated pair of public keys.
pub(crate) async fn joined_wallet_ids(
    pool: &sqlx::PgPool,
    identity: &Identity,
) -> sqlx::Result<Vec<[u8; 32]>> {
    sqlx::query_scalar(
        "SELECT wallet_id FROM wallet_signers
         WHERE signing_key = $1 AND encryption_key = $2 AND join_signature IS NOT NULL",
    )
    .bind(identity.signing)
    .bind(identity.encryption)
    .fetch_all(pool)
    .await
}

/// Load complete rosters in manifest order for the selected wallets.
pub(crate) async fn list(
    connection: &mut PgConnection,
    wallet_ids: &[[u8; 32]],
) -> sqlx::Result<Vec<SignerRow>> {
    sqlx::query_as(
        "SELECT wallet_id, signer_index, signing_key, encryption_key, join_order
         FROM wallet_signers
         WHERE wallet_id = ANY($1)
         ORDER BY wallet_id, signer_index",
    )
    .bind(wallet_ids)
    .fetch_all(connection)
    .await
}

/// Insert the complete canonical roster with zero-based signer indices.
pub(crate) async fn insert_roster(
    connection: &mut PgConnection,
    manifest: &Manifest,
) -> sqlx::Result<()> {
    let signing: Vec<_> = manifest
        .signers
        .iter()
        .map(|signer| signer.signing)
        .collect();
    let encryption: Vec<_> = manifest
        .signers
        .iter()
        .map(|signer| signer.encryption)
        .collect();
    sqlx::query(
        "INSERT INTO wallet_signers (wallet_id, signer_index, signing_key, encryption_key)
         SELECT $1, ordinality - 1, signing_key, encryption_key
         FROM unnest($2::bytea[], $3::bytea[]) WITH ORDINALITY AS roster(signing_key, encryption_key, ordinality)",
    )
    .bind(manifest.wallet_id.0)
    .bind(signing)
    .bind(encryption)
    .execute(connection)
    .await?;
    Ok(())
}

/// Record only the first consent while the caller holds the wallet lock.
pub(crate) async fn record_join(
    connection: &mut PgConnection,
    id: WalletId,
    consent: &Consent,
) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE wallet_signers
         SET join_signature = $3, joined_at = now(),
             join_order = (SELECT count(join_signature) FROM wallet_signers WHERE wallet_id = $1)
         WHERE wallet_id = $1 AND signer_index = $2 AND join_signature IS NULL",
    )
    .bind(id.0)
    .bind(i16::try_from(consent.wallet_index)?)
    .bind(&consent.signature)
    .execute(connection)
    .await?;
    Ok(())
}

/// Load the verified consents of a fully joined wallet in first-join order.
pub(crate) async fn creation_consents(
    connection: &mut PgConnection,
    id: WalletId,
) -> anyhow::Result<Vec<Consent>> {
    let rows = sqlx::query_as::<_, (i16, [u8; 64])>(
        "SELECT signer_index, join_signature FROM wallet_signers
         WHERE wallet_id = $1 ORDER BY join_order",
    )
    .bind(id.0)
    .fetch_all(connection)
    .await?;
    rows.into_iter()
        .map(|(index, signature)| {
            Ok(Consent {
                wallet_index: index.try_into()?,
                signature: signature.to_vec(),
            })
        })
        .collect()
}
