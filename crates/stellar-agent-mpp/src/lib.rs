//! Pays a Machine Payments Protocol (MPP) charge on Stellar testnet.
//!
//! The payee sponsors the transaction: the wallet signs one token transfer, and
//! the payee's server pays the fee and submits. The crate sends no HTTP or MCP
//! message to the payee; the caller transports the challenge and the credential.
//!
//! # Steps of a charge
//!
//! 1. [`select_and_validate`] reads the challenge and binds it to the request.
//! 2. [`prepare_sponsored`] simulates the unsigned transfer.
//! 3. The caller evaluates its policy with [`mpp_value_effects`].
//! 4. [`persist_prepared_authorization`] stores the charge and, if required, a
//!    pending approval.
//! 5. [`service::commit_with_audit`] claims the charge, spends its approval,
//!    books it, signs it and returns the credential once.
//! 6. [`parse_receipt`] and [`MppAuthorizationStore::record_receipt`] store what
//!    the host reports. Only [`reconcile_transaction`] checks the ledger.
//!
//! # Networks
//!
//! Mainnet is refused when a challenge is read, a charge is prepared or stored,
//! and before a commit reads state or signs.

pub mod challenge;
pub mod context;
pub mod credential;
pub mod error;
pub mod json;
pub mod limits;
pub mod policy;
pub mod receipt;
pub mod reconcile;
pub mod service;
pub mod sponsored;
pub mod state;
pub mod store;

pub use challenge::{
    ChallengeEcho, ChallengeInput, SelectedChallenge, StellarChargeRequest, select_and_validate,
};
pub use context::{HttpRequestContext, McpOperationKind, McpRequestContext, RequestContext};
pub use credential::{CredentialOutput, build_credential};
pub use error::{MppError, MppErrorCode};
pub use policy::mpp_value_effects;
pub use receipt::{PaymentReceipt, ReceiptInput, parse_receipt};
pub use reconcile::{
    ReconciliationResult, ReconciliationRpc, StellarReconciliationRpc, TransactionObservation,
    TransactionStatus, reconcile_transaction,
};
pub use service::{
    ApprovalDisposition, ApprovalStoreOpener, AuthorizationPreview, AuthorizationStatusView,
    AuthorizedCharge, BeforeSignError, WithheldCharge, authorization_status, commit_authorization,
    open_and_verify_approval, open_mpp_approval_store, persist_prepared_authorization,
    verify_pending_approval,
};
pub use sponsored::{
    PreparedSponsoredCharge, SponsoredRpc, StellarSponsoredRpc, commit_sponsored, prepare_sponsored,
};
pub use state::{
    AuthorizationRecord, AuthorizationStatus, HostObservation, LedgerOutcome,
    authorization_fingerprint,
};
pub use store::{
    MppAuthorizationStore, MppStateReset, StaleCarry, absent_state_approval_lookup_error,
    absent_state_lookup_error,
};

/// The MPP payment method that the wallet supports.
pub const STELLAR_METHOD: &str = "stellar";

/// The MPP intent that the wallet supports.
pub const CHARGE_INTENT: &str = "charge";

/// The network that a challenge must name.
pub const TESTNET_NETWORK: &str = "stellar:testnet";

/// The SDK release whose wire format the crate follows.
pub const MPP_TYPESCRIPT_SDK_PIN: &str = "@stellar/mpp@0.7.1";
