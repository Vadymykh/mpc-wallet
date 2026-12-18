//! Ordered consents for each signing request.
use protocol::{RequestId, WalletId, workflow::Consent};
use sqlx::PgConnection;

/// Recorded approval of a wallet-scoped request.
#[derive(sqlx::FromRow)]
pub(crate) struct ApprovalRow {
    /// Wallet containing the approving signer.
    pub wallet_id: [u8; 32],
    /// Request approved by the signer.
    pub request_id: [u8; 32],
    /// Signer's canonical wallet position.
    pub signer_index: i16,
    /// Ed25519 consent signature.
    pub signature: [u8; 64],
}

/// Load approvals in first-approval order within each request.
pub(crate) async fn list(
    connection: &mut PgConnection,
    wallet_ids: &[[u8; 32]],
    requests: Option<&[[u8; 32]]>,
) -> sqlx::Result<Vec<ApprovalRow>> {
    sqlx::query_as(
        "SELECT wallet_id, request_id, signer_index, signature
         FROM signing_approvals
         WHERE wallet_id = ANY($1) AND ($2::bytea[] IS NULL OR request_id = ANY($2))
         ORDER BY wallet_id, request_id, approval_order",
    )
    .bind(wallet_ids)
    .bind(requests)
    .fetch_all(connection)
    .await
}

/// Append a first approval while the caller holds the request lock.
pub(crate) async fn record(
    connection: &mut PgConnection,
    wallet_id: WalletId,
    request_id: RequestId,
    consent: &Consent,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO signing_approvals (wallet_id, request_id, signer_index, signature, approval_order)
         SELECT $1, $2, $3, $4, count(*)
         FROM signing_approvals WHERE wallet_id = $1 AND request_id = $2
         HAVING count(*) FILTER (WHERE signer_index = $3) = 0",
    )
    .bind(wallet_id.0)
    .bind(request_id.0)
    .bind(i16::try_from(consent.wallet_index)?)
    .bind(&consent.signature)
    .execute(connection)
    .await?;
    Ok(())
}
