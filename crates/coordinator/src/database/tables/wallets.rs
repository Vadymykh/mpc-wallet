//! Wallet configuration and creation status queries.
use protocol::{Identity, Manifest, WalletId};
use sqlx::PgConnection;

/// Stored wallet configuration without its signer roster.
#[derive(sqlx::FromRow)]
pub(crate) struct WalletRow {
    /// Commitment to the configuration and nonce.
    pub id: [u8; 32],
    /// Manifest protocol version.
    pub protocol_version: i16,
    /// Public wallet derivation input.
    pub nonce: [u8; 32],
    /// Required number of signers.
    pub threshold: i16,
    /// Creation phase.
    pub status: String,
    /// Compressed public key of a completed wallet.
    pub public_key: Option<[u8; 33]>,
}

/// Find a wallet for inspection, including before the caller joins.
pub(crate) async fn get_by_id(
    connection: &mut PgConnection,
    id: WalletId,
) -> sqlx::Result<Option<WalletRow>> {
    sqlx::query_as("SELECT id, protocol_version, nonce, threshold, status, public_key FROM wallets WHERE id = $1")
        .bind(id.0)
        .fetch_optional(connection)
        .await
}

/// List wallets with recorded consent from this exact identity, oldest first.
pub(crate) async fn joined_by(
    connection: &mut PgConnection,
    identity: &Identity,
) -> sqlx::Result<Vec<WalletRow>> {
    sqlx::query_as(
        "SELECT w.id, w.protocol_version, w.nonce, w.threshold, w.status, w.public_key
         FROM wallets w
         JOIN wallet_signers s ON s.wallet_id = w.id
         WHERE s.signing_key = $1 AND s.encryption_key = $2
           AND s.join_signature IS NOT NULL
         ORDER BY w.created_at, w.id",
    )
    .bind(identity.signing)
    .bind(identity.encryption)
    .fetch_all(connection)
    .await
}

/// Insert a pending wallet or lock the existing row before allocating join order.
pub(crate) async fn initialize_or_lock(
    connection: &mut PgConnection,
    manifest: &Manifest,
) -> anyhow::Result<bool> {
    let inserted = sqlx::query(
        "INSERT INTO wallets (id, protocol_version, nonce, threshold)
         VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO NOTHING",
    )
    .bind(manifest.wallet_id.0)
    .bind(i16::from(manifest.version))
    .bind(manifest.nonce)
    .bind(i16::try_from(manifest.threshold)?)
    .execute(&mut *connection)
    .await?
    .rows_affected()
        == 1;

    if !inserted {
        sqlx::query("SELECT id FROM wallets WHERE id = $1 FOR UPDATE")
            .bind(manifest.wallet_id.0)
            .fetch_one(connection)
            .await?;
    }
    Ok(inserted)
}

/// Claim a pending wallet only when every roster member has joined.
pub(crate) async fn claim_creation(
    connection: &mut PgConnection,
    id: WalletId,
) -> sqlx::Result<bool> {
    let result = sqlx::query(
        "UPDATE wallets w SET status = 'creating'
         WHERE w.id = $1 AND w.status = 'pending'
           AND (SELECT count(*) >= w.threshold AND count(*) = count(join_signature)
                FROM wallet_signers WHERE wallet_id = w.id)",
    )
    .bind(id.0)
    .execute(connection)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Finalize a claimed wallet or acknowledge an identical outcome after a lost response.
pub(crate) async fn finish_creation(
    pool: &sqlx::PgPool,
    id: WalletId,
    public_key: Option<[u8; 33]>,
) -> sqlx::Result<bool> {
    let result = sqlx::query(
        "UPDATE wallets SET status = CASE WHEN $2::bytea IS NULL THEN 'failed' ELSE 'created' END,
                            public_key = $2
         WHERE id = $1 AND (status = 'creating'
            OR (status IN ('created', 'failed') AND public_key IS NOT DISTINCT FROM $2))",
    )
    .bind(id.0)
    .bind(public_key)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Permanently close all creation attempts left active by the previous coordinator.
pub(crate) async fn fail_interrupted_creations(pool: &sqlx::PgPool) -> anyhow::Result<u64> {
    let result = sqlx::query("UPDATE wallets SET status = 'failed' WHERE status = 'creating'")
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}
