//! Versioned wallet messages shared by the coordinator and signers.

mod manifest;
mod message;
mod signing;
pub mod workflow;

pub use manifest::{Identity, Manifest};
pub use message::{Destination, Envelope, Join, Payload, Phase, ServerMessage};
pub use signing::{Signing, ethereum_address};

/// Wire protocol version accepted in wallet manifests.
pub const VERSION: u8 = 1;

/// Maximum number of identities in a wallet roster.
pub const MAX_SIGNERS: usize = 16;

/// Maximum size in bytes of a WebSocket protocol frame.
pub const MAX_FRAME: usize = 2 * 1024 * 1024;

/// Time allowed for a coordinator session, including the wait for peers.
pub const CREATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
