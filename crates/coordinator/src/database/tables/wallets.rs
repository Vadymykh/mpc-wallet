//! Wallet configuration and creation status queries.
use protocol::{Identity, WalletId};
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
