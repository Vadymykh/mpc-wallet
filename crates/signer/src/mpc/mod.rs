//! Client-side CGGMP24 protocols and authenticated round delivery.
mod creation;
mod session;
mod signing;

pub(super) use creation::create_wallet;
pub(super) use signing::sign;

/// Bind each CGGMP24 phase to its session commitment.
fn execution_id(commitment: [u8; 32], phase: &[u8]) -> Vec<u8> {
    [b"mpc-wallet/v1/".as_slice(), phase, &commitment].concat()
}
