//! Core library of the Stellar agent wallet.
//!
//! It holds what the CLI, the MCP server, and the network crate share:
//! amounts, the [`WalletError`] taxonomy, the JSON [`Envelope`], profiles,
//! policy, approvals, the audit log, log redaction, and the unlock window.
//!
//! The crate opens no network connection and starts no async runtime.
//! [`rpc_budget::bound_stage`] needs a Tokio runtime with its time driver.
//! An embedder pairs this crate with `stellar-agent-network`, which signs and
//! submits transactions.
//!
//! See the [research record](https://github.com/christian-rogobete/stellar-cli-wallet-agents-research)
//! for architecture, threat model, and requirements.

#![deny(unsafe_code)]
#![deny(missing_docs)]

/// Pending approvals and their attestation.
pub mod approval;

pub mod asset_id;

pub mod cross_check;

/// Hash-chained audit log.
pub mod audit_log;

pub mod constants;

pub mod build_info;

pub mod amount;

pub mod counterparty;

pub mod error;

pub mod file_lock;

pub mod regular_file;

pub mod http_body;

pub mod keyring_errors;

pub mod envelope;

pub mod observability;

pub mod rpc_budget;

pub mod policy;

pub mod protected;

pub mod profile;
pub mod redact;

pub mod smart_account;

pub mod hex;

pub mod protocol_consts;

/// Canonical `G` and `M` destinations of classic payments.
pub mod payment_accounts;

pub mod classic_address;

pub mod sc_address;

pub mod scval;

/// Timestamp formatting.
pub mod timefmt;

/// Test-only process initialization trace; inert in production builds.
pub mod test_trace;

pub mod wire_stroops;

pub mod wallet;

pub mod envelope_decode;

pub mod sac_payment;

pub use amount::{
    ANCHOR_AMOUNT_MAX_DECIMAL_PLACES, ANCHOR_AMOUNT_MAX_LEN, AnchorAmount, AnchorAmountError,
    McpAmountArgument, McpMemoTextArgument, STELLAR_DECIMALS, StellarAmount,
};
pub use approval::{
    ApprovalError, DEFAULT_TTL_MS, EXPECTED_NONCE_LEN, PendingApproval, PendingApprovalStore,
    compute_attestation, envelope_sha256, process_uid_for_attestation, verify_attestation,
};
pub use audit_log::{
    AuditEntry, AuditWriter, AuditWriterRegistry, EventKind, PartialRotationState, PolicyDecision,
    VerifyError, VerifyOk, VerifyWarning, verify_log,
};
pub use counterparty::is_valid_ldh_home_domain;
pub use envelope::{Envelope, EnvelopeError, OutputFormat};
pub use error::{
    AddressField, ApprovalFailure, AuthError, AuthMismatchReason, ErrorCategory, InternalError,
    LedgerError, NetworkError, ProtocolError, SubmissionError, ValidationError, WalletError,
    WalletStateError,
};
pub use observability::{
    FormatChoice, InitError, RedactingJsonFormatter, SubscriberConfig, init_subscriber,
    init_subscriber_with, redact_first5_last5, untrusted_display_bounded,
};
// `NoopPolicyEngine` is not re-exported here, so each site that constructs it
// names `policy::NoopPolicyEngine` and an audit finds it.
pub use policy::{
    ApprovalRequest, BuildRegistryError, Decision, DenyReason, McpToolRegistration, PolicyEngine,
    ToolDescriptor,
};
pub use protocol_consts::{BASE_RESERVE_STROOPS, DEFAULT_CLASSIC_FEE_STROOPS, STROOPS_PER_XLM};
// `policy::PolicyError` is not re-exported here, because it must not be taken
// for part of the `WalletError` taxonomy.
pub use envelope_decode::{EnvelopeDecodeError, decode_authoritative_args, stroops_to_human};
pub use policy::v1::{
    AccountIdentityView, AccountReserveLookupError, AccountReservesView, CounterpartyCacheView,
    Criterion, EvalContext, PolicyDocument, PolicyEngineV1, PolicyRule, RuleMatch, ScopeId,
    Sep10SessionView, Sep45SessionView,
};
pub use smart_account::auth_digest::{AuthDigest, compute_auth_digest};
pub use smart_account::rule_id::{
    ContextRuleId, EncodeContextRuleIdsError, encode_context_rule_ids,
};
pub use wallet::{
    DEFAULT_TTL_SECONDS, LockedSeed, MAX_TTL_SECONDS, MlockRequired, Wallet, WalletLifecycleError,
};
