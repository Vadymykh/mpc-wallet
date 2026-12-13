//! Client-side CGGMP24 wallet creation and signing.

mod client;
mod identity;
mod mpc;
mod socket;
mod storage;
mod wallet;

pub use client::Client;
pub use identity::LocalIdentity;
pub use wallet::PublicWallet;
