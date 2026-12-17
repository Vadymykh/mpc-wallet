//! Immutable request contents and final signatures.
use sqlx::PgConnection;

/// One queued request, including its final signature when available.
#[derive(sqlx::FromRow)]
pub(crate) struct RequestRow {
    /// Wallet that owns this queue.
    pub wallet_id: [u8; 32],
    /// Request identifier within the wallet.
    pub id: [u8; 32],
    /// Precomputed signing digest.
    pub digest: [u8; 32],
    /// Exact JSON text reviewed by signers.
    pub payload: String,
    /// Final Ethereum signature, absent for pending requests.
    pub signature: Option<[u8; 65]>,
}

/// Load each selected wallet's requests in queue order.
pub(crate) async fn list(
    connection: &mut PgConnection,
    wallet_ids: &[[u8; 32]],
) -> sqlx::Result<Vec<RequestRow>> {
    sqlx::query_as(
        "SELECT wallet_id, id, digest, payload, signature
         FROM signing_requests
         WHERE wallet_id = ANY($1)
         ORDER BY wallet_id, queue_position",
    )
    .bind(wallet_ids)
    .fetch_all(connection)
    .await
}
