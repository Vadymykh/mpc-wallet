//! Ordered consents for each signing request.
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
) -> sqlx::Result<Vec<ApprovalRow>> {
    sqlx::query_as(
        "SELECT wallet_id, request_id, signer_index, signature
         FROM signing_approvals
         WHERE wallet_id = ANY($1)
         ORDER BY wallet_id, request_id, approval_order",
    )
    .bind(wallet_ids)
    .fetch_all(connection)
    .await
}
