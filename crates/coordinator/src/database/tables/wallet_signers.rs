//! Ordered wallet rosters and membership.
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
