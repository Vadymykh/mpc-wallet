//! Immutable request contents and final signatures.
use protocol::{RequestId, WalletId, workflow::SigningRequest};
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
    requests: Option<&[[u8; 32]]>,
) -> sqlx::Result<Vec<RequestRow>> {
    sqlx::query_as(
        "SELECT wallet_id, id, digest, payload, signature
         FROM signing_requests
         WHERE wallet_id = ANY($1) AND ($2::bytea[] IS NULL OR id = ANY($2))
         ORDER BY wallet_id, queue_position",
    )
    .bind(wallet_ids)
    .bind(requests)
    .fetch_all(connection)
    .await
}

/// Insert a new request or lock an identical pending request until its approval is recorded.
pub(crate) async fn initialize_or_lock(
    connection: &mut PgConnection,
    wallet_id: WalletId,
    request: &SigningRequest,
) -> sqlx::Result<bool> {
    let inserted = sqlx::query(
        "INSERT INTO signing_requests (wallet_id, id, digest, payload)
         VALUES ($1, $2, $3, $4) ON CONFLICT (wallet_id, id) DO NOTHING",
    )
    .bind(wallet_id.0)
    .bind(request.id.0)
    .bind(request.digest.0)
    .bind(&request.json)
    .execute(&mut *connection)
    .await?;
    if inserted.rows_affected() == 1 {
        return Ok(true);
    }

    let existing_request_without_signature = sqlx::query(
        "SELECT id FROM signing_requests
         WHERE wallet_id = $1 AND id = $2 AND digest = $3 AND payload = $4
           AND signature IS NULL
         FOR UPDATE",
    )
    .bind(wallet_id.0)
    .bind(request.id.0)
    .bind(request.digest.0)
    .bind(&request.json)
    .fetch_optional(connection)
    .await?;
    Ok(existing_request_without_signature.is_some())
}

/// An identical retry preserves the original signature and completion time.
pub(crate) async fn complete(
    pool: &sqlx::PgPool,
    wallet_id: WalletId,
    request_id: RequestId,
    signature: [u8; 65],
) -> sqlx::Result<bool> {
    let result = sqlx::query(
        "UPDATE signing_requests SET signature = $3, signed_at = COALESCE(signed_at, now())
         WHERE wallet_id = $1 AND id = $2 AND (signature IS NULL OR signature = $3)",
    )
    .bind(wallet_id.0)
    .bind(request_id.0)
    .bind(signature)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}
