//! Client-side CGGMP24 wallet creation and signing.

mod client;
pub use client::Client;
mod identity;
mod signing;
mod storage;
mod transport;
mod wallet;

pub use identity::LocalIdentity;
pub use signing::SignRequest;
pub use wallet::Wallet;

/// Bind each CGGMP24 phase to its session commitment.
fn execution_id(commitment: [u8; 32], phase: &[u8]) -> Vec<u8> {
    [b"mpc-wallet/v1/".as_slice(), phase, &commitment].concat()
}
