//! Coordinator operations grouped by workflow.
mod wallet_discovery;
pub use wallet_discovery::{UserSnapshot, WalletDiscovery};
mod wallet_creation;
pub use wallet_creation::{CreationOutcome, WalletCreation};
mod transaction_signing;
pub use transaction_signing::TransactionSigning;
mod transaction_history;
pub use transaction_history::TransactionHistory;
mod coordinator_recovery;
pub use coordinator_recovery::CoordinatorRecovery;

#[cfg(all(test, feature = "database-tests"))]
mod testing;

/// Keep related batch reads on a single database snapshot.
const SNAPSHOT: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";
