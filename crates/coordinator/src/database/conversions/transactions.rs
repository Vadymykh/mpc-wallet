//! Restore transaction history without connection or active signing state.
use crate::database::tables::{signing_approvals::ApprovalRow, signing_requests::RequestRow};
use anyhow::Result;
use protocol::{
    Prehash, RequestId, WalletId,
    workflow::{Consent, SigningRequest, TransactionState, TransactionStatus},
};
use std::collections::HashMap;

/// Attach ordered approvals to their wallet-scoped requests without changing queue order.
pub(in crate::database) fn assemble_transactions(
    requests: Vec<RequestRow>,
    approvals: Vec<ApprovalRow>,
) -> Result<Vec<TransactionState>> {
    let mut by_request = HashMap::new();
    for approval in approvals {
        by_request
            .entry((approval.wallet_id, approval.request_id))
            .or_insert_with(Vec::new)
            .push(Consent {
                wallet_index: approval.signer_index.try_into()?,
                signature: approval.signature.to_vec(),
            });
    }

    let mut transactions = Vec::with_capacity(requests.len());
    for row in requests {
        let request = SigningRequest {
            id: RequestId(row.id),
            digest: Prehash(row.digest),
            json: row.payload,
        };
        request.validate()?;
        transactions.push(TransactionState {
            wallet_id: WalletId(row.wallet_id),
            request,
            approvals: by_request
                .remove(&(row.wallet_id, row.id))
                .unwrap_or_default(),
            ready: Default::default(),
            status: match row.signature {
                Some(signature) => TransactionStatus::Signed(signature.to_vec()),
                None => TransactionStatus::Pending,
            },
        });
    }
    Ok(transactions)
}
