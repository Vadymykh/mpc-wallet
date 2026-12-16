//! Versioned wallet messages shared by the coordinator and signers.

mod authentication;
mod manifest;
mod relay;
mod session;
mod signing;
mod values;
pub mod workflow;

pub use authentication::SessionAuthentication;
pub use manifest::{Identity, Manifest};
pub use relay::{Destination, Envelope, Payload, Phase, ServerMessage};
pub use session::SessionPurpose;
pub use signing::{SigningContext, ethereum_address, verify_signature};
pub use values::{Prehash, RequestId, WalletId};

/// WebSocket route for wallet operations.
pub const WALLET_ROUTE: &str = "/v1/wallets/ws";

/// Path appended to the wallet WebSocket endpoint for MPC sessions.
pub const MPC_ROUTE_SUFFIX: &str = "/mpc";

/// Wire protocol version accepted in wallet manifests.
pub const VERSION: u8 = 1;

/// Maximum number of signers in a wallet.
pub const MAX_SIGNERS: usize = 16;

/// Maximum size in bytes of a WebSocket protocol frame.
pub const MAX_FRAME: usize = 2 * 1024 * 1024;

/// Time allowed for a coordinator session, including the wait for peers.
pub const MPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
