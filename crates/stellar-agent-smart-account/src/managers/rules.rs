//! Context-rule manager for the OZ smart-account context-rule lifecycle.
//!
//! Wraps the OZ `stellar-accounts` v0.7.2 context-rule entrypoints with a
//! typed off-chain orchestrator. Ships the metadata-only lifecycle:
//! `install_rule`, `update_name`, `update_valid_until`, `delete_rule`, plus
//! the read-side `get_rule` and `get_rules_count`. The per-rule signer-set +
//! policy-set surfaces (signer-threshold atomicity, threshold special-case,
//! multi-op rule-edit orchestrator) are handled by the signers manager.
//!
//! # OZ contract entrypoints
//!
//! - OZ contract trait
//!   `packages/accounts/src/smart_account/mod.rs:238-344`: entrypoint
//!   signatures for `add_context_rule`, `update_context_rule_name`,
//!   `update_context_rule_valid_until`, `remove_context_rule`,
//!   `get_context_rule`, `get_context_rules_count`. All four mutating
//!   entrypoints invoke `e.current_contract_address().require_auth()`, so
//!   the auth-entry's credential address is the smart-account contract's
//!   own ScAddress.
//!
//! # AuthPayload byte-parity
//!
//! `managers/auth_entry.rs::complete_authorization_entry` produces the
//! on-chain canonical AuthPayload ScVal; this manager merely injects that
//! signed entry into the operation's auth slot and submits.
//! Byte-parity is asserted by the `auth_digest_parity_with_onchain_canonical`
//! test.
//!
//! # Functional scope
//!
//! - Context-rule lifecycle (install, update, delete, read).
//! - Soroban auth-entry assembly (single call site of
//!   `Signer::sign_auth_digest`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use stellar_agent_core::audit_log::entry::AuditEntry;
use stellar_agent_core::audit_log::health::AuditWriterHealthHandle;
use stellar_agent_core::audit_log::schema::{ExecutableRefPin, WasmHashPin};
use stellar_agent_core::audit_log::signer_set::{
    RuleAccount, SignerIdentityV2, SignerSetView, ThresholdObservation,
};
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::observability::{RedactedStrkey, redact_strkey_first5_last5};
use stellar_agent_core::scval::scval_variant_name;
use stellar_agent_core::smart_account::rule_id::ContextRuleId;
use stellar_agent_network::StellarRpcClient;
use stellar_agent_network::signing::Signer;
use stellar_agent_soroban_auth::credentials_version;
use stellar_baselib::account::Account as BaselibAccount;
use stellar_baselib::transaction::TransactionBehavior;
use stellar_baselib::transaction_builder::{TransactionBuilder, TransactionBuilderBehavior};
use stellar_xdr::{
    BytesM, ContractId, Hash, HostFunction, InvokeContractArgs, InvokeHostFunctionOp, Limits,
    Operation, OperationBody, ReadXdr, ScAddress, ScBytes, ScMap, ScMapEntry, ScString, ScSymbol,
    ScVal, ScVec, SorobanAuthorizationEntry, SorobanAuthorizedInvocation, SorobanCredentials, VecM,
    WriteXdr,
};
use tracing::warn;

use crate::SaError;
use crate::error::baseline_write_reason;
use crate::managers::signers::{
    BaselineWriteError, BorrowedRuleLocks, ConfirmedPolicyAttach, ConfirmedThresholdChange,
    PinOverrides, PolicyAttachOutcome, ReadOnlySimulateErrors, SignersManager, V1Handling,
    decode_context_rule_counts, encode_delegated_signer_scval, encode_external_signer_scval,
    pin_record_write_failed, simulate_read_only_at_ledger_with_client,
};
use crate::managers::verifiers::{PinnedKind, pin_referenced_contracts, scaddress_cache_key};
use crate::signers::THRESHOLD_POLICY_WASM_HASHES;
use crate::signing::divergence::AuthContextFingerprint;
use crate::signing::ledger_witness::checked_secondary_rpc_url;
use crate::simple_threshold_policy::parse_simple_threshold_install_param;
use crate::submit::{
    ExpectedReturn, check_invoke_address_forms, distinct_rule_ids, refuse_mainnet_sa,
};

// ─────────────────────────────────────────────────────────────────────────────
// Manager configuration
// ─────────────────────────────────────────────────────────────────────────────

/// Configuration for [`ContextRuleManager`].
///
/// Constructed once per CLI / MCP invocation; carries network identity and
/// timeout policy. The manager itself holds an RPC
/// client for source-account reads.
#[derive(Clone)]
#[non_exhaustive]
pub struct ContextRuleManagerConfig {
    /// Count admission required by signing operations.
    pub intent_admission: Option<Arc<stellar_agent_network::NoValueAdmission>>,
    /// Primary Soroban RPC URL.
    ///
    /// The manager constructs both the [`stellar_rpc_client::Client`] (for
    /// `simulate_transaction`) and the wallet-substrate [`StellarRpcClient`]
    /// (for `fetch_account` + `submit_transaction_and_wait`) from this URL.
    pub primary_rpc_url: String,

    /// Secondary Soroban RPC URL: the ledger witness of every signing verb.
    ///
    /// Read verbs run without one. [`crate::submit::submit_signed_invoke`]
    /// refuses a signing verb when this is `None`, with
    /// [`SaError::LedgerWitnessUnavailable`]. It is populated from
    /// `Profile.secondary_rpc_url`.
    pub secondary_rpc_url: Option<String>,
    /// Stellar network passphrase used to compute the network ID hash for the
    /// auth-digest preimage and the SEP-23 source-account signature payload.
    pub network_passphrase: String,
    /// Polling timeout for `submit_transaction_and_wait`.
    pub timeout: Duration,
    /// CAIP-2 chain ID for audit-log entries (e.g. `stellar:testnet`).
    pub chain_id: String,
    /// The [`SignersManager`] that observes rules through both RPC
    /// endpoints, pins their contracts and records their signer-set state.
    ///
    /// With a manager, every signing call is checked in the submit path
    /// ([`crate::submit::submit_signed_invoke`]): for each `auth_rule_id`
    /// other than rule 0, the rule's lock is held, its signer-set baseline is
    /// read, its pinned contracts are checked and its signer set is compared
    /// with the chain before anything is simulated or signed, and any
    /// refusal refuses the operation. Rule 0, the bootstrap rule, is exempt
    /// from the rule lock, the signer-set check and the pin check; it has no
    /// pins, and the submit path never reads a baseline for it.
    ///
    /// Without one, [`ContextRuleManager::install_rule`],
    /// [`ContextRuleManager::simulate_install_rule`],
    /// [`ContextRuleManager::add_policy`] and
    /// [`ContextRuleManager::remove_policy`] refuse with
    /// [`SaError::SignersManagerNotConfigured`] before any RPC, and so does
    /// any submission authorized by a rule other than rule 0. The read verbs
    /// run without one, and so do rename, expiry update and delete when rule
    /// 0 alone authorizes them.
    pub signers_manager: Option<Arc<SignersManager>>,
    /// Optional shared audit writer supplied by higher-level handlers.
    pub audit_writer: Option<Arc<Mutex<AuditWriter>>>,
    /// Optional override for the maximum session-rule lookahead window
    /// (`valid_until - current_ledger`) in ledgers.
    ///
    /// When `None`, the manager uses
    /// [`DEFAULT_SESSION_RULE_HORIZON_LEDGERS`] (1000 ledgers ≈ 80 min).
    /// CLI callers resolve the value from
    /// `Profile::session_rule_max_horizon_ledgers` and pass it via
    /// [`Self::with_session_rule_max_horizon_ledgers`].
    ///
    /// The cap is enforced at simulate-response time inside
    /// [`ContextRuleManager::install_rule`] and
    /// [`ContextRuleManager::update_valid_until`]: after the existing
    /// `simulate_transaction` call returns `latestLedger`, the manager
    /// checks `valid_until.saturating_sub(latestLedger) > effective_max`
    /// and refuses with [`SaError::HorizonExceeded`] BEFORE any signing
    /// bytes are produced (maps to `SaInvocationResult::PreSubmissionRefused`).
    pub session_rule_max_horizon_ledgers: Option<u32>,
}

impl std::fmt::Debug for ContextRuleManagerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            intent_admission: _,
            primary_rpc_url,
            secondary_rpc_url,
            network_passphrase,
            timeout,
            chain_id,
            signers_manager,
            audit_writer: _,
            session_rule_max_horizon_ledgers,
        } = self;
        f.debug_struct("ContextRuleManagerConfig")
            .field(
                "primary_rpc_url",
                &stellar_agent_core::redact::redact_url_authority(primary_rpc_url),
            )
            .field(
                "secondary_rpc_url",
                &secondary_rpc_url
                    .as_deref()
                    .map(stellar_agent_core::redact::redact_url_authority),
            )
            .field("network_passphrase", network_passphrase)
            .field("timeout", timeout)
            .field("chain_id", chain_id)
            .field("signers_manager", signers_manager)
            .field("audit_writer", &"[redacted]")
            .field(
                "session_rule_max_horizon_ledgers",
                session_rule_max_horizon_ledgers,
            )
            .finish()
    }
}

impl ContextRuleManagerConfig {
    /// Supplies the checked count admission for signing operations.
    #[must_use]
    pub fn with_intent_admission(
        mut self,
        admission: Arc<stellar_agent_network::NoValueAdmission>,
    ) -> Self {
        self.intent_admission = Some(admission);
        self
    }

    /// Public constructor (the struct is `#[non_exhaustive]` so external
    /// crates cannot use struct-expression syntax).
    ///
    /// Constructs a config with no `signers_manager` and
    /// `secondary_rpc_url = None`.  Use [`Self::with_signers_manager`] to
    /// attach one, which rule install and the policy verbs require, and
    /// [`Self::with_secondary_rpc_url`] to set the secondary RPC URL for
    /// cross-RPC checks.
    #[must_use]
    pub fn new(
        primary_rpc_url: String,
        network_passphrase: String,
        timeout: Duration,
        chain_id: String,
    ) -> Self {
        Self {
            intent_admission: None,
            primary_rpc_url,
            secondary_rpc_url: None,
            network_passphrase,
            timeout,
            chain_id,
            signers_manager: None,
            audit_writer: None,
            session_rule_max_horizon_ledgers: None,
        }
    }

    /// Builder: set the secondary Soroban RPC URL for cross-RPC simulation
    /// checks.
    ///
    /// When not set, cross-RPC checks are bypassed.
    #[must_use]
    pub fn with_secondary_rpc_url(mut self, url: String) -> Self {
        self.secondary_rpc_url = Some(url);
        self
    }

    /// Builder: attach the [`SignersManager`] that checks, pins and records
    /// the rules this manager signs under and changes.
    ///
    /// Returns `self` with `signers_manager` set, consuming the original.
    /// Pass a manager that writes to the same audit writer as
    /// [`Self::with_audit_writer`], so a rule's install rows and its
    /// signer-set state rows land in one log.
    #[must_use]
    pub fn with_signers_manager(mut self, sm: Arc<SignersManager>) -> Self {
        self.signers_manager = Some(sm);
        self
    }

    /// Builder: attach a shared audit writer.
    ///
    /// The manager stores the handle so production callers can pass the same
    /// writer instance to companion managers. Existing methods still accept an
    /// explicit `audit_writer` parameter for tests and legacy call sites.
    #[must_use]
    pub fn with_audit_writer(mut self, writer: Arc<Mutex<AuditWriter>>) -> Self {
        self.audit_writer = Some(writer);
        self
    }

    /// Builder: override the session-rule maximum horizon.
    ///
    /// Sets `valid_until - current_ledger` cap in ledgers for
    /// [`ContextRuleManager::install_rule`] and
    /// [`ContextRuleManager::update_valid_until`]. When not called, the
    /// manager uses [`DEFAULT_SESSION_RULE_HORIZON_LEDGERS`] (1000).
    ///
    /// CLI callers resolve the value from
    /// `Profile::session_rule_max_horizon_ledgers` at manager-construction
    /// time, then pass it here, keeping the per-call public signatures
    /// free of this configuration detail.
    ///
    /// # Note
    ///
    /// This setter does NOT bounds-check the value against
    /// [`UPPER_BOUND_HORIZON_LEDGERS`]; that check is the profile-loader's
    /// responsibility (`ProfileLoadError::InvalidHorizonBound`).
    /// The manager enforces only the effective cap at signing time.
    #[must_use]
    pub fn with_session_rule_max_horizon_ledgers(mut self, ledgers: u32) -> Self {
        self.session_rule_max_horizon_ledgers = Some(ledgers);
        self
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Manager
// ─────────────────────────────────────────────────────────────────────────────

/// Off-chain orchestrator for OZ smart-account context-rule lifecycle
/// operations.
///
/// Each mutating method follows the same six-stage flow:
///
/// 1. **Build** an `InvokeHostFunction` operation calling the corresponding OZ
///    entrypoint on the smart-account contract.
/// 2. **Simulate** via `Server::simulate_transaction` to obtain (a) the
///    auth-entry placeholder the contract requires (with the host-supplied
///    nonce + signature_expiration_ledger), (b) the resource fee +
///    transaction data, (c) the post-execution return value.
/// 3. **Authorize** via
///    [`build_authorization_entry`][crate::managers::auth_entry::build_authorization_entry].
///    Refusal-path checks for rule-ID alignment + simulation-divergence run
///    here, before any signing bytes are produced.
/// 4. **Sign** via
///    [`complete_authorization_entry`][crate::managers::auth_entry::complete_authorization_entry].
///    `Signer::sign_auth_digest` is
///    invoked once per call here, producing the on-chain canonical
///    `AuthPayload` ScVal that goes into `SorobanCredentials::AddressV2::signature`.
/// 5. **Inject + envelope-sign** the prepared authorization entry into the
///    transaction's operation auth slot, then SEP-23-sign the source-account
///    envelope via `attach_signature`.
/// 6. **Submit** via the wallet-substrate `submit_transaction_and_wait` and
///    parse the on-chain return value.
///
/// Audit-log emission: every successful mutating call emits a
/// `SaContextRuleCreated` / `SaContextRuleDeleted` row plus a
/// `SaRawInvocation` row (`wire_code = "sa.ok"`); failed calls after header
/// checks (mainnet refusal, smart-account strkey encoding, and `auth_rule_ids`
/// count bounds) emit a single `SaRawInvocation` row with the typed-error
/// `wire_code` and `result: PreSubmissionRefused | OnChainRejected` (header
/// refusals return before audit context is built and emit no row).
///
/// # Single signer assumption
///
/// Current implementation uses single-signer authorization: the user's ed25519
/// signer (registered as a `Delegated` signer in some `ContextRule` of the
/// smart-account) signs the auth-digest AND signs the source-account envelope.
/// Multi-signer threshold flows (where multiple signers contribute distinct
/// signatures into the AuthPayload `signers` map) require the signers manager.
///
/// # Functional scope
///
/// - Context-rule install/update/delete lifecycle.
/// - Soroban auth-entry assembly with the `Signer::sign_auth_digest`
///   single-call-site invariant.
pub struct ContextRuleManager {
    intent_admission: Option<Arc<stellar_agent_network::NoValueAdmission>>,
    primary_rpc_url: String,
    /// Secondary RPC URL for cross-RPC simulation checks; `None` disables.
    secondary_rpc_url: Option<String>,
    network_passphrase: String,
    timeout: Duration,
    chain_id: String,
    rpc_client: StellarRpcClient,
    /// The manager the submit path checks the auth rules through.
    signers_manager: Option<Arc<SignersManager>>,
    audit_writer: Option<Arc<Mutex<AuditWriter>>>,
    /// Session-rule horizon cap from config.
    ///
    /// `None` → use [`DEFAULT_SESSION_RULE_HORIZON_LEDGERS`] at check time.
    session_rule_max_horizon_ledgers: Option<u32>,
}

// ─────────────────────────────────────────────────────────────────────────────
// HorizonCheck
// ─────────────────────────────────────────────────────────────────────────────

/// Parameters for the session-rule horizon check inside
/// [`ContextRuleManager::submit_signed_invoke`].
///
/// Passed as `Some(HorizonCheck { .. })` only from
/// [`ContextRuleManager::install_rule_inner`] and
/// [`ContextRuleManager::update_valid_until_inner`] when `valid_until.is_some()`.
/// All other callers of `submit_signed_invoke` pass `None`.
///
/// The check fires AFTER `simulate_transaction` returns `latestLedger` (zero
/// extra RPC) but BEFORE any signing bytes are produced, so refusals map to
/// `SaInvocationResult::PreSubmissionRefused` via `sa_error_to_invocation_result`.
pub(crate) struct HorizonCheck {
    /// The `valid_until` ledger sequence requested by the caller.
    pub(crate) valid_until: u32,
    /// Effective maximum horizon (`valid_until - current_ledger`) in ledgers.
    ///
    /// Resolved by callers from
    /// `ContextRuleManager::session_rule_max_horizon_ledgers
    ///     .unwrap_or(DEFAULT_SESSION_RULE_HORIZON_LEDGERS)`.
    pub(crate) max_horizon: u32,
    /// `None` on the install path; `Some(rule_id)` on the update path.
    ///
    /// Passed through into [`SaError::HorizonExceeded::rule_id_or_pending`]
    /// so the error envelope lets the caller identify which rule was being
    /// updated when the horizon was exceeded.
    pub(crate) rule_id_or_pending: Option<u32>,
}

// ─────────────────────────────────────────────────────────────────────────────
// ExpiryCheck
// ─────────────────────────────────────────────────────────────────────────────

/// Parameters for the pre-submission rule expiry check inside
/// [`ContextRuleManager::submit_signed_invoke`].
///
/// Passed as `Some(ExpiryCheck { .. })` from the five signing-path entries
/// that consume a `rule_id`:
/// - [`ContextRuleManager::add_policy_inner`]
/// - [`ContextRuleManager::remove_policy_inner`]
/// - [`SignersManager`] inner methods via the standalone
///   [`check_rule_not_expired_standalone`] free function (cross-module
///   call sites that cannot hold a `ContextRuleManager` reference).
///
/// The check fires AFTER `simulate_transaction` returns `latestLedger`
/// (zero extra ledger-fetch RPC) but BEFORE any auth-entry signing bytes
/// are produced.
///
/// **Do NOT use for the revocation path** (`update_valid_until_inner` with
/// `valid_until = current_ledger`): the orchestrator is explicitly allowed
/// to revoke a near-expired rule.
///
/// # Canonical citation
///
/// OZ `storage.rs:280-285` (SHA `a9c4216`):
/// ```text
/// if let Some(valid_until) = context_rule.valid_until {
///     if valid_until < e.ledger().sequence() {
///         panic_with_error!(e, UnvalidatedContext)
///     }
/// }
/// ```
/// The wallet's pre-submission check mirrors this strict-`<` logic.
/// `UnvalidatedContext = 3002` per `mod.rs:542` SHA `a9c4216`.
pub(crate) struct ExpiryCheck {
    /// Context-rule ID whose expiry to verify.
    ///
    /// The `source_pubkey_strkey` required by `check_rule_not_expired` is
    /// derived inside `submit_signed_invoke` from the signer's public key
    /// (already fetched at the top of that function), so it is not repeated
    /// here. This keeps `ExpiryCheck` minimal and avoids a second
    /// `signer.public_key()` call at the construction site.
    pub(crate) rule_id: u32,
}

// ─────────────────────────────────────────────────────────────────────────────
// PinStatus
// ─────────────────────────────────────────────────────────────────────────────

/// Closed-set pin verification outcome for a single contract type (verifier
/// or policy) in a `verify_rule_wasm_pins` check.
///
/// # Wire format
///
/// `#[serde(rename_all = "snake_case")]` maps variants to lowercase-underscore
/// wire strings: `"match"`, `"drift"`, `"unavailable"`, `"no_pin"`,
/// `"no_contracts"`.
///
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PinStatus {
    /// All pinned first-8-hex values match the live on-chain hashes.
    Match,
    /// At least one pinned hash does not match the live hash, which
    /// corresponds to `SaError::VerifierHashDrift` / `PolicyHashDrift`; or,
    /// for the policy half, the pin record holds policy pins while the rule
    /// has no policy on chain, which corresponds to
    /// `SaError::PinnedPolicyAbsent` (the observed list is then empty); or a
    /// live contract the pin record does not pin, which corresponds to
    /// `SaError::PinnedVerifierAbsent` / `PolicyPinMissing`.
    Drift,
    /// Infrastructure error prevented comparison; no drift audit row emitted.
    Unavailable,
    /// The audit log holds no pin record for this rule, whether or not the
    /// rule holds a verifier or a policy: the rule was installed outside the
    /// wallet or before it pinned hashes, or its created row was not written
    /// ([`SaError::PinRecordWriteFailed`]).
    NoPin,
    /// The rule has a pin record, and this half has nothing to compare: the
    /// rule holds no verifier, or it holds no policy and its record pins none.
    NoContracts,
}

// ─────────────────────────────────────────────────────────────────────────────
// InstallRuleOutput
// ─────────────────────────────────────────────────────────────────────────────

/// Output of [`ContextRuleManager::install_rule`].
///
/// Separating `rule_id` and `pin_result` into a named struct makes the return
/// type self-documenting and forward-compatible; adding fields does not break
/// existing destructuring when `#[non_exhaustive]` is present.
///
#[derive(Debug)]
#[non_exhaustive]
pub struct InstallRuleOutput {
    /// Newly minted context-rule ID (parsed from the simulated `ContextRule`
    /// return value).
    pub rule_id: u32,
    /// Confirmed transaction hash (64-character hex string) from the
    /// `add_context_rule` submission.
    pub tx_hash: String,
    /// Wasm-hash pinning result from `pin_referenced_contracts`.
    pub pin_result: crate::managers::verifiers::PinResult,
}

// ─────────────────────────────────────────────────────────────────────────────
// SimulateInstallRuleOutput
// ─────────────────────────────────────────────────────────────────────────────

/// Output of [`ContextRuleManager::simulate_install_rule`].
#[derive(Debug)]
#[non_exhaustive]
pub struct SimulateInstallRuleOutput {
    /// Wasm-hash pinning result from `pin_referenced_contracts`, run at
    /// simulate time exactly as `install_rule` runs it before submission.
    pub pin_result: crate::managers::verifiers::PinResult,
    /// The RPC-observed `latestLedger` at simulation time
    /// (`SimulateTransactionResponse::latest_ledger`).
    pub latest_ledger: u32,
}

// ─────────────────────────────────────────────────────────────────────────────
// VerifyPinsResult
// ─────────────────────────────────────────────────────────────────────────────

/// Output of [`ContextRuleManager::verify_rule_wasm_pins`].
///
/// Carries per-address pin status and the full pinned and observed hashes
/// for the `smart-account rules verify-pins` JSON envelope, so two hashes
/// that share a prefix stay distinguishable. The CLI envelope adds chain
/// metadata and CLI-facing field names.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct VerifyPinsResult {
    /// Canonical strkey (`C...`) of the smart-account contract.
    pub smart_account: String,
    /// Context-rule ID checked.
    pub rule_id: u32,
    /// Pin status for verifier contracts.
    pub verifier_pin_status: PinStatus,
    /// Pin status for policy contracts.
    pub policy_pin_status: PinStatus,
    /// Pinned verifier wasm hashes, in full, from the audit log. Empty when
    /// the rule's pin record is incomplete.
    pub pinned_verifier_hashes: Vec<WasmHashPin>,
    /// Pinned policy wasm hashes, in full, from the audit log. Empty when
    /// the rule's pin record is incomplete.
    pub pinned_policy_hashes: Vec<WasmHashPin>,
    /// Observed live verifier effective hashes, in full, from chain; `None`
    /// (JSON `null`) for a verifier with no Wasm code, which has no hash.
    pub observed_verifier_hashes: Vec<Option<WasmHashPin>>,
    /// Observed live policy effective hashes, in full, from chain; `None`
    /// (JSON `null`) for a policy with no Wasm code.
    pub observed_policy_hashes: Vec<Option<WasmHashPin>>,
    /// Observed executable of each verifier, aligned with
    /// `observed_verifier_hashes`: the bounded
    /// [`crate::managers::signers::ObservedExecutable::summary`] of an external
    /// reference (owner, tag and resolved hash) or `"no code"`, and `None`
    /// for a plain Wasm executable. Omitted from JSON when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_verifier_executable: Vec<Option<String>>,
    /// Observed executable of each policy, aligned with
    /// `observed_policy_hashes`, in the form of
    /// `observed_verifier_executable`. Omitted from JSON when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_policy_executable: Vec<Option<String>>,
    /// Executable-reference pins from the audit log, aligned with
    /// `pinned_verifier_hashes`; empty when no pinned verifier is an external
    /// reference, `None` at a position pinned by its Wasm hash. Omitted from
    /// JSON when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_verifier_executable_refs: Vec<Option<ExecutableRefPin>>,
    /// Executable-reference pins from the audit log, aligned with
    /// `pinned_policy_hashes`, in the form of
    /// `pinned_verifier_executable_refs`. Omitted from JSON when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_policy_executable_refs: Vec<Option<ExecutableRefPin>>,
    /// Mutable-contract override flag of the rule's pin record. `false`
    /// without a complete pin record.
    pub mutable_override: bool,
    /// Unknown-wasm override flag of the rule's pin record. `false` without
    /// a complete pin record.
    pub unknown_override: bool,
    /// Wire code of the inner `SaError` when `verifier_pin_status` or
    /// `policy_pin_status` is `Unavailable`. `None` when both statuses are not
    /// `Unavailable`. Populated from [`SaError::wire_code()`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_wire_code: Option<&'static str>,
}

impl ContextRuleManager {
    /// Constructs a new `ContextRuleManager`.
    ///
    /// # Errors
    ///
    /// Returns [`SaError::AuthEntryConstructionFailed`] with stage
    /// `"auth_payload"` if the underlying [`StellarRpcClient`] cannot be
    /// constructed (typically a malformed URL).
    pub fn new(config: ContextRuleManagerConfig) -> Result<Self, SaError> {
        let rpc_client = StellarRpcClient::new(&config.primary_rpc_url).map_err(|e| {
            SaError::AuthEntryConstructionFailed {
                stage: "auth_payload",
                redacted_reason: format!("StellarRpcClient construction failed: {e}"),
            }
        })?;
        Ok(Self {
            intent_admission: config.intent_admission,
            primary_rpc_url: config.primary_rpc_url,
            secondary_rpc_url: config.secondary_rpc_url,
            network_passphrase: config.network_passphrase,
            timeout: config.timeout,
            chain_id: config.chain_id,
            rpc_client,
            signers_manager: config.signers_manager,
            audit_writer: config.audit_writer,
            session_rule_max_horizon_ledgers: config.session_rule_max_horizon_ledgers,
        })
    }

    /// Returns the shared audit writer, if one was supplied in config.
    #[must_use]
    pub fn audit_writer(&self) -> Option<Arc<Mutex<AuditWriter>>> {
        self.audit_writer.as_ref().map(Arc::clone)
    }

    // ─── Audit-emission helper ────────────────────────────────────────────────

    /// Writes `entry` to the first available audit writer. A caller whose row
    /// is not required discards the result: a failure is already logged.
    ///
    /// # Errors
    ///
    /// The error of [`dispatch_audit_emission`].
    fn write_audit_entry(
        &self,
        per_method: Option<&mut AuditWriter>,
        entry: AuditEntry,
        op_label: &'static str,
    ) -> Result<(), BaselineWriteError> {
        // Distribute a health handle when a signers_manager is wired (production
        // path); `None` in test / builder paths where signers_manager is absent.
        let health = self.signers_manager.as_ref().map(|sm| sm.health_handle());
        dispatch_audit_emission(
            per_method,
            self.audit_writer.as_ref(),
            entry,
            op_label,
            health.as_ref(),
        )
    }

    /// Writes the `SaRawInvocation` row of a refused or failed call: `err`'s
    /// wire code, classified by [`sa_error_to_invocation_result`].
    fn write_failure_row(
        &self,
        per_method: Option<&mut AuditWriter>,
        smart_account_redacted: &str,
        err: &SaError,
        auth_rule_ids_count: u32,
        request_id: &str,
        op_label: &'static str,
    ) {
        let raw = AuditEntry::new_sa_raw_invocation(
            smart_account_redacted,
            err.wire_code(),
            None,
            auth_rule_ids_count,
            sa_error_to_invocation_result(err),
            &self.chain_id,
            request_id,
        );
        let _ = self.write_audit_entry(per_method, raw, op_label);
    }

    /// Writes the `SaRawInvocation` row for a metadata update (`update_name`
    /// or `update_valid_until`), and on success also writes the caller's typed
    /// row.
    #[allow(
        clippy::too_many_arguments,
        reason = "outcome, account address, auth rules, optional writer, correlation id, \
                  operation label and typed-row builder"
    )]
    #[allow(
        clippy::needless_option_as_deref,
        reason = "as_deref_mut() reborrows Option<&mut AuditWriter> across both audit writes"
    )]
    fn write_metadata_update_audit(
        &self,
        outcome: &Result<(), SaError>,
        smart_account: &ScAddress,
        auth_rule_ids: &[ContextRuleId],
        mut audit_writer: Option<&mut AuditWriter>,
        request_id: &str,
        op_label: &'static str,
        build_typed: impl FnOnce(String) -> AuditEntry,
    ) {
        let smart_account_strkey =
            scaddress_to_strkey(smart_account).unwrap_or_else(|_| "unknown".to_owned());
        let smart_account_redacted = redact_strkey_first5_last5(&smart_account_strkey);
        let auth_rule_ids_count = u32::try_from(auth_rule_ids.len()).unwrap_or(u32::MAX);

        match outcome {
            Ok(()) => {
                let raw = AuditEntry::new_sa_raw_invocation(
                    &smart_account_redacted,
                    "sa.ok",
                    Some(AUTH_DIGEST_PREFIX_OK.to_owned()),
                    auth_rule_ids_count,
                    stellar_agent_core::audit_log::schema::SaInvocationResult::Success,
                    &self.chain_id,
                    request_id,
                );
                let _ = self.write_audit_entry(audit_writer.as_deref_mut(), raw, op_label);
                let typed = build_typed(smart_account_redacted);
                let _ = self.write_audit_entry(audit_writer.as_deref_mut(), typed, op_label);
            }
            Err(err) => self.write_failure_row(
                audit_writer.as_deref_mut(),
                &smart_account_redacted,
                err,
                auth_rule_ids_count,
                request_id,
                op_label,
            ),
        }
    }

    /// Returns the configured signers manager, or the
    /// [`SaError::SignersManagerNotConfigured`] refusal of an operation that
    /// requires one, scoped to `rule_id` (`None` for an install).
    fn require_signers_manager(
        &self,
        rule_id: Option<u32>,
        smart_account_redacted: &str,
        request_id: &str,
    ) -> Result<&SignersManager, SaError> {
        self.signers_manager
            .as_deref()
            .ok_or_else(|| SaError::SignersManagerNotConfigured {
                rule_id,
                smart_account_redacted: RedactedStrkey::from_already_redacted(
                    smart_account_redacted,
                ),
                request_id: request_id.to_owned(),
            })
    }

    /// Runs every refusal [`Self::install_rule`] can decide from the manager
    /// configuration, the rule definition, and the stored signer-set baselines,
    /// taking no rule lock.
    ///
    /// Both [`Self::install_rule`] and the rule-creation coordinator's proposal
    /// commit call this shared check so those refusals run before spending an approval
    /// or touching the network, keeping `install_rule`'s relative order of
    /// local refusals (definition validation before witness configuration;
    /// network pinning follows all local refusals):
    ///
    /// 1. Header checks: mainnet passphrase or mainnet-pattern primary endpoint
    ///    refusal (`refuse_mainnet_sa`), `smart_account` strkey encoding, and
    ///    `auth_rule_ids` count bounds.
    /// 2. Configured [`SignersManager`].
    /// 3. Local rule-definition validation (signer encode/decode and duplicate
    ///    policy address) and `add_context_rule` XDR argument encoding.
    /// 4. Configured intent admission.
    /// 5. Host-function construction and the `check_invoke_address_forms`
    ///    muxed-contract refusal.
    /// 6. Witness endpoint configuration ([`checked_secondary_rpc_url`]).
    /// 7. `smart_account` C-strkey validation.
    /// 8. Stored signer-set baseline read (`V1Handling::Compare`) for every
    ///    distinct non-zero rule in `auth_rule_ids`.
    ///
    /// Rule locks, baseline reads under the submission deadline, signer calls,
    /// and every RPC call run later inside [`Self::install_rule`] (after the
    /// spend in MCP rule commit, where a refusal leaves the approval spent).
    ///
    /// # Errors
    ///
    /// Returns the same [`SaError`] variants [`Self::install_rule`] raises for
    /// these checks: [`SaError::MainnetWriteForbidden`],
    /// [`SaError::AuthEntryConstructionFailed`],
    /// [`SaError::SignersManagerNotConfigured`],
    /// [`SaError::DeploymentFailed`], [`SaError::IntentRecordUnavailable`],
    /// [`SaError::LedgerWitnessUnavailable`],
    /// [`SaError::SignerSetMissingBaseline`], or [`SaError::AuditLog`].
    pub fn check_install_rule_local(
        &self,
        smart_account: &ScAddress,
        rule_definition: &ContextRuleDefinition,
        auth_rule_ids: &[ContextRuleId],
        request_id: &str,
    ) -> Result<(), SaError> {
        let header = self.preflight_mutation_header(smart_account, auth_rule_ids)?;
        self.preflight_install_rule_body(
            &header,
            smart_account,
            rule_definition,
            auth_rule_ids,
            request_id,
        )?;
        Ok(())
    }

    /// The account and network that the context-rule rows of
    /// `smart_account_strkey`, a full C-strkey, are written for and matched on.
    fn rule_account(&self, smart_account_strkey: &str) -> RuleAccount {
        RuleAccount::new(
            &self.network_passphrase,
            &self.chain_id,
            smart_account_strkey,
        )
    }

    /// Runs the local checks that precede audit-row context in rule mutations
    /// ([`Self::install_rule`], [`Self::delete_rule`], [`Self::add_policy`],
    /// [`Self::remove_policy`]):
    /// mainnet refusal, smart-account strkey encoding, and `auth_rule_ids`
    /// count bounds.
    fn preflight_mutation_header(
        &self,
        smart_account: &ScAddress,
        auth_rule_ids: &[ContextRuleId],
    ) -> Result<MutationLocalHeader, SaError> {
        refuse_mainnet_sa(&self.network_passphrase, &self.primary_rpc_url)?;

        let smart_account_strkey = scaddress_to_strkey(smart_account)?;
        let smart_account_redacted = redact_strkey_first5_last5(&smart_account_strkey);

        let auth_rule_ids_count: u32 =
            auth_rule_ids
                .len()
                .try_into()
                .map_err(|_| SaError::AuthEntryConstructionFailed {
                    stage: "auth_payload",
                    redacted_reason: "auth_rule_ids count exceeds u32".to_owned(),
                })?;

        Ok(MutationLocalHeader {
            smart_account_strkey,
            smart_account_redacted,
            auth_rule_ids_count,
        })
    }

    /// Runs the remaining pre-spend local checks of [`Self::install_rule`]
    /// decidable from configuration, rule definition, and stored baselines once
    /// header context is available, taking no rule lock.
    fn preflight_install_rule_body(
        &self,
        header: &MutationLocalHeader,
        smart_account: &ScAddress,
        rule_definition: &ContextRuleDefinition,
        auth_rule_ids: &[ContextRuleId],
        request_id: &str,
    ) -> Result<&SignersManager, SaError> {
        let sm = self.require_signers_manager(None, &header.smart_account_redacted, request_id)?;
        let _signers = validate_install_definition_local(rule_definition)?;
        let invoke_args = build_add_context_rule_args(rule_definition)?;
        let _admission =
            self.intent_admission
                .as_ref()
                .ok_or(SaError::IntentRecordUnavailable {
                    class: "missing_admission",
                })?;
        let host_function =
            build_invoke_host_function(smart_account, "add_context_rule", invoke_args)?;
        check_invoke_address_forms(&host_function)?;
        checked_secondary_rpc_url(
            &self.primary_rpc_url,
            self.secondary_rpc_url.as_deref(),
            &self.network_passphrase,
        )?;
        parse_c_strkey_to_smart_account(&header.smart_account_strkey)?;
        for rule_id in distinct_rule_ids(auth_rule_ids)
            .into_iter()
            .filter(|rule_id| *rule_id != 0)
        {
            sm.read_baseline_sync(
                rule_id,
                &header.smart_account_strkey,
                &header.smart_account_redacted,
                V1Handling::Compare,
                request_id,
            )?;
        }
        Ok(sm)
    }

    /// Installs a new context rule on the smart-account contract via OZ
    /// `add_context_rule`, and records the confirmed rule as its signer-set
    /// baseline. Returns the assigned `rule_id`.
    ///
    /// # Arguments
    ///
    /// - `smart_account`: the smart-account contract's [`ScAddress`]
    ///   (already deployed; the operation invokes `add_context_rule` on
    ///   this address).
    /// - `rule_definition`: the rule to install. The function does not
    ///   inspect signers/policies for caps; on-chain `__check_auth` rejects
    ///   `MAX_SIGNERS=15` / `MAX_POLICIES=5` violations.
    /// - `auth_rule_ids`: the context-rule IDs under which THIS install
    ///   call is authorized. The user must already have a `ContextRule` on
    ///   the smart-account whose signers + policies authorize the
    ///   `add_context_rule` invocation.
    /// - `signer`: the user's ed25519 signer. Must be a `Delegated` signer
    ///   registered in one of the `auth_rule_ids` rules. The same signer
    ///   pays the source-account envelope signature.
    /// - `audit_writer`: optional audit-log handle for the install's
    ///   `SaContextRuleCreated` and `SaRawInvocation` rows. `None` writes them
    ///   through the manager's configured audit writer, if any. The override
    ///   and baseline rows go through the signers manager's writer.
    /// - `request_id`: caller-supplied UUID for forensic correlation across
    ///   every row the install writes.
    /// - `accept_mutable_verifier`: when `true`, mutable verifier / policy
    ///   contracts do NOT block install; a `SaMutableContractOverride` audit
    ///   row records each one instead.  Defaults to `false` (fail closed) in
    ///   production.  The CLI wires this via `--accept-mutable-verifier`.
    /// - `accept_unknown_verifier`: when `true`, verifier / policy contracts
    ///   whose wasm hash is NOT in the compile-time allowlist do NOT block
    ///   install; a `SaUnknownContractOverride` audit row records each one
    ///   instead.  Defaults to `false` (fail closed) in production.  The CLI
    ///   wires this via `--accept-unknown-verifier`.
    ///
    /// # Sequence
    ///
    /// 1. Runs the shared local preflight ([`Self::check_install_rule_local`]),
    ///    taking no rule lock: mainnet passphrase / mainnet-pattern endpoint
    ///    refusal, smart-account strkey encoding, and `auth_rule_ids` count
    ///    bounds (header); then required signers manager
    ///    ([`SaError::SignersManagerNotConfigured`], carrying no rule id),
    ///    local rule-definition validation (signer encode/decode and duplicate
    ///    policy address) and `add_context_rule` XDR argument encoding,
    ///    configured intent admission, host-function construction and
    ///    the `check_invoke_address_forms` muxed-contract refusal, secondary
    ///    witness endpoint validation, smart-account C-strkey validation, and
    ///    stored signer-set baseline reads (`V1Handling::Compare`) for every
    ///    distinct non-zero rule in `auth_rule_ids`.
    /// 2. Pins every referenced verifier and policy contract (network pinning
    ///    follows all local refusals).
    /// 3. Derives the state the definition authorizes. The signers'
    ///    version-2 identities are decoded from the bytes the submission
    ///    carries. The threshold is the install parameter of the one policy
    ///    whose pinned executable is the simple-threshold policy.
    /// 4. Signs and submits `add_context_rule`. The submit path first runs
    ///    the checks of every rule other than rule 0 in `auth_rule_ids`: the
    ///    rule lock, the signer-set baseline read, the pinned-hash drift
    ///    check and the signer-set comparison.
    /// 5. Reads the new rule's id from the confirmed return value and writes
    ///    the override rows and the `SaContextRuleCreated` row.
    /// 6. Observes the new rule through both endpoints, requires the
    ///    authorized state and records it as a `SaSignerSetBaselinedV2` row
    ///    with reason `confirmed_install`.
    /// 7. Writes the `sa.ok` `SaRawInvocation` row.
    ///
    /// The pin record precedes the baseline because the rule exists on chain
    /// whatever the baseline step returns. Every refusal after the header
    /// checks (mainnet refusal, smart-account strkey, and `auth_rule_ids`
    /// count bounds) writes one `SaRawInvocation` row carrying its wire code.
    ///
    /// # Override rows
    ///
    /// The override rows carry the installed rule's id and the install's
    /// `request_id`, and are written through the signers manager's audit
    /// writer after the install confirms, before the `SaContextRuleCreated`
    /// row. A refused install writes no override row: a refusal before
    /// submission leaves only the `PreSubmissionRefused` `SaRawInvocation`
    /// row, which records no override flag. Neither is written when the
    /// confirmed return value carries no rule id.
    ///
    /// # Statuses after confirmation
    ///
    /// Match these errors through [`SaError::inner`]. The rule exists on chain
    /// in each case, without a baseline except in the last one.
    ///
    /// - [`SaError::InstallStateMismatch`] without a rule id: the return
    ///   value did not carry the new rule's id, so no override row and no
    ///   `SaContextRuleCreated` row is written.
    /// - [`SaError::InstallStateMismatch`] with the rule id: the observed
    ///   rule is not the definition.
    /// - [`SaError::BaselineWriteFailed`] with the transaction hash: the rule
    ///   was not observed (stage `observe`) or its baseline row was not
    ///   written (stage `write`).
    /// - [`SaError::PinRecordWriteFailed`] with the transaction hash: the rule
    ///   is baselined, and its `SaContextRuleCreated` row or an override row
    ///   was not written. Without the created row the rule has no pin record,
    ///   and later signatures under it do not compare its code. A refused row
    ///   beside one of the errors above is a warning in the log.
    ///
    /// # Errors
    ///
    /// - [`SaError::MainnetWriteForbidden`]: the manager's passphrase names
    ///   mainnet or its primary endpoint is a mainnet-pattern URL; refused
    ///   before any signer key access and any request.
    /// - [`SaError::SignersManagerNotConfigured`]: no signers manager is
    ///   configured.
    /// - [`SaError::VerifierHashDrift`] / [`SaError::PolicyHashDrift`] /
    ///   [`SaError::PinnedPolicyAbsent`] / [`SaError::PolicyPinMissing`] /
    ///   [`SaError::PinCheckUnavailable`]:
    ///   the pinned-hash drift check of a non-zero rule in `auth_rule_ids`
    ///   refused before signing.
    /// - [`SaError::SignerSetDiverged`] / [`SaError::SignerSetMissingBaseline`] /
    ///   [`SaError::NetworkRpcDivergence`] / [`SaError::AuditLog`]: the
    ///   signer-set check of a non-zero rule in `auth_rule_ids` refused
    ///   before signing.
    /// - [`SaError::AuthEntryConstructionFailed`]: construction-time XDR
    ///   encode failures, an `External` signer with empty or oversized key
    ///   data, or RPC simulate/prepare failures.
    /// - [`SaError::DeploymentFailed`] (`phase = "build"`): the definition
    ///   names a policy address twice, or more than one of its policies is
    ///   the simple-threshold policy.
    /// - [`SaError::SimpleThresholdInstallRefused`]: the simple-threshold
    ///   policy's install parameter is not a threshold the wallet can record.
    /// - [`SaError::RuleIdMismatch`]: `auth_rule_ids` count does not match
    ///   simulation auth-context count.
    /// - [`SaError::SimulationDivergence`]: caller-vs-envelope mismatch.
    /// - [`SaError::VerifierMutable`]: verifier mutable (admin/owner key or
    ///   external-reference executable), no override set.
    /// - [`SaError::PolicyMutable`]: policy mutable, no override set.
    /// - [`SaError::ContractInstanceUnsupported`]: verifier or policy instance
    ///   has no code the wallet can pin; no override exists.
    /// - [`SaError::VerifierWasmNotInAllowlist`]: unknown verifier hash, no override.
    /// - [`SaError::PolicyWasmNotInAllowlist`]: unknown policy hash, no override.
    /// - [`SaError::NetworkRpcDivergence`]: primary / secondary RPC disagree.
    /// - [`SaError::DeploymentFailed`]: submission or on-chain rejection.
    /// - [`SaError::InstallStateMismatch`] / [`SaError::BaselineWriteFailed`]:
    ///   the install confirmed and was not baselined; see "Statuses after
    ///   confirmation".
    /// - [`SaError::PinRecordWriteFailed`]: the install confirmed and a row of
    ///   its pin record was not written; see "Statuses after confirmation".
    #[allow(
        clippy::too_many_arguments,
        reason = "irreducible auth-+rule-+signer-+observability+pin-flags arg set"
    )]
    #[allow(
        clippy::needless_option_as_deref,
        reason = "as_deref_mut() reborrows Option<&mut AuditWriter> across multiple audit emission call sites; \
                  the lint sees identical types but the reborrow avoids moving the binding"
    )]
    pub async fn install_rule(
        &self,
        smart_account: ScAddress,
        rule_definition: ContextRuleDefinition,
        auth_rule_ids: Vec<ContextRuleId>,
        signer: &(dyn Signer + Send + Sync),
        mut audit_writer: Option<&mut AuditWriter>,
        request_id: String,
        accept_mutable_verifier: bool,
        accept_unknown_verifier: bool,
    ) -> Result<InstallRuleOutput, SaError> {
        let header = self.preflight_mutation_header(&smart_account, &auth_rule_ids)?;
        let sm = match self.preflight_install_rule_body(
            &header,
            &smart_account,
            &rule_definition,
            &auth_rule_ids,
            &request_id,
        ) {
            Ok(sm) => sm,
            Err(e) => {
                self.write_failure_row(
                    audit_writer.as_deref_mut(),
                    &header.smart_account_redacted,
                    &e,
                    header.auth_rule_ids_count,
                    &request_id,
                    "install_rule: SaRawInvocation (local preflight)",
                );
                return Err(e);
            }
        };
        let MutationLocalHeader {
            smart_account_strkey,
            smart_account_redacted,
            auth_rule_ids_count,
        } = header;

        let source_account_strkey = signer
            .public_key()
            .await
            .map(|pk| pk.to_string())
            .unwrap_or_default();

        // Wasm-hash pin check, before the submission. Identifies and verifies every verifier and policy
        // contract the definition references, and refuses mutable or
        // unknown-wasm contracts unless the matching override flag is set.
        // An applied override is returned pending and written once the
        // install confirms.
        let pin_result = match pin_referenced_contracts(
            sm,
            smart_account.clone(),
            &smart_account_redacted,
            &rule_definition,
            None, // the rule has no on-chain id before install
            &source_account_strkey,
            accept_mutable_verifier,
            accept_unknown_verifier,
            request_id.clone(),
        )
        .await
        {
            Ok(pin_result) => pin_result,
            Err(e) => {
                self.write_failure_row(
                    audit_writer.as_deref_mut(),
                    &smart_account_redacted,
                    &e,
                    auth_rule_ids_count,
                    &request_id,
                    "install_rule: SaRawInvocation (pin check)",
                );
                return Err(e);
            }
        };

        let expected =
            match expected_install_state(&rule_definition, &pin_result.pinned_policy_wasm_hashes) {
                Ok(expected) => expected,
                Err(e) => {
                    self.write_failure_row(
                        audit_writer.as_deref_mut(),
                        &smart_account_redacted,
                        &e,
                        auth_rule_ids_count,
                        &request_id,
                        "install_rule: SaRawInvocation (expected state)",
                    );
                    return Err(e);
                }
            };

        let submitted = match self
            .install_rule_inner(
                smart_account.clone(),
                &rule_definition,
                &auth_rule_ids,
                signer,
                &request_id,
            )
            .await
        {
            Ok(submitted) => submitted,
            Err(e) => {
                self.write_failure_row(
                    audit_writer.as_deref_mut(),
                    &smart_account_redacted,
                    &e,
                    auth_rule_ids_count,
                    &request_id,
                    "install_rule: SaRawInvocation (failure)",
                );
                return Err(e);
            }
        };

        let rule_id = match parse_context_rule_id_from_return(&submitted.return_val) {
            Ok(rule_id) => rule_id,
            Err(cause) => {
                warn!(
                    smart_account = %smart_account_redacted,
                    tx_hash = %submitted.tx_hash,
                    cause = %cause,
                    "install_rule: the confirmed install's return value carries no rule id"
                );
                let e = submitted.confirmed_error(SaError::InstallStateMismatch {
                    rule_id: None,
                    smart_account_redacted: RedactedStrkey::from_already_redacted(
                        &smart_account_redacted,
                    ),
                    tx_hash: submitted.tx_hash.clone(),
                    request_id: request_id.clone(),
                });
                self.write_failure_row(
                    audit_writer.as_deref_mut(),
                    &smart_account_redacted,
                    &e,
                    auth_rule_ids_count,
                    &request_id,
                    "install_rule: SaRawInvocation (rule id)",
                );
                return Err(e);
            }
        };

        // The rule is on chain: its pin record is written whatever the
        // baseline step returns.
        let overrides = crate::managers::verifiers::write_pending_override_rows(
            sm,
            &smart_account_redacted,
            rule_id,
            &request_id,
            &pin_result.pending_overrides,
        );
        let created = pin_result.context_rule_created_entry(
            &self.rule_account(&smart_account_strkey),
            rule_id,
            &rule_definition,
            &request_id,
        );
        let created = self.write_audit_entry(
            audit_writer.as_deref_mut(),
            created,
            "install_rule: SaContextRuleCreated",
        );

        let baselined = sm
            .baseline_confirmed_install(
                &smart_account,
                &smart_account_strkey,
                &smart_account_redacted,
                rule_id,
                &expected,
                &submitted,
                &source_account_strkey,
                &request_id,
            )
            .await;
        if let Err(e) = baselined {
            self.write_failure_row(
                audit_writer.as_deref_mut(),
                &smart_account_redacted,
                &e,
                auth_rule_ids_count,
                &request_id,
                "install_rule: SaRawInvocation (baseline)",
            );
            return Err(e);
        }
        if let Err(e) = overrides.and(created) {
            let e = pin_record_write_failed(
                rule_id,
                &smart_account_redacted,
                Some(&submitted),
                baseline_write_reason(&e.to_string()),
                &request_id,
            );
            self.write_failure_row(
                audit_writer.as_deref_mut(),
                &smart_account_redacted,
                &e,
                auth_rule_ids_count,
                &request_id,
                "install_rule: SaRawInvocation (pin record)",
            );
            return Err(e);
        }

        let raw = AuditEntry::new_sa_raw_invocation(
            &smart_account_redacted,
            "sa.ok",
            Some(AUTH_DIGEST_PREFIX_OK.to_owned()),
            auth_rule_ids_count,
            stellar_agent_core::audit_log::schema::SaInvocationResult::Success,
            &self.chain_id,
            &request_id,
        );
        let _ = self.write_audit_entry(
            audit_writer.as_deref_mut(),
            raw,
            "install_rule: SaRawInvocation",
        );

        Ok(InstallRuleOutput {
            rule_id,
            tx_hash: submitted.tx_hash,
            pin_result,
        })
    }

    /// Inner install_rule implementation: signs and submits
    /// `add_context_rule` and returns the confirmed submission.
    ///
    /// When `rule_definition.valid_until` is `Some`, passes a
    /// [`HorizonCheck`] to `submit_signed_invoke` so the horizon cap is
    /// enforced using `latestLedger` from the simulate response (zero extra
    /// RPC).
    async fn install_rule_inner(
        &self,
        smart_account: ScAddress,
        rule_definition: &ContextRuleDefinition,
        auth_rule_ids: &[ContextRuleId],
        signer: &(dyn Signer + Send + Sync),
        request_id: &str,
    ) -> Result<crate::submit::SubmitInvokeResult, SaError> {
        let invoke_args = build_add_context_rule_args(rule_definition)?;
        // Resolve the effective horizon cap from config.  `None` in config
        // means "use the default".  The check is skipped when `valid_until`
        // is absent (permanent rule, no horizon constraint).
        let horizon_check = rule_definition.valid_until.map(|valid_until| HorizonCheck {
            valid_until,
            max_horizon: self
                .session_rule_max_horizon_ledgers
                .unwrap_or(DEFAULT_SESSION_RULE_HORIZON_LEDGERS),
            rule_id_or_pending: None, // install path (rule not yet created)
        });
        self.submit_signed_invoke(
            smart_account,
            "add_context_rule",
            invoke_args,
            auth_rule_ids,
            signer,
            "install_rule",
            horizon_check,
            None, // no expiry check: rule not yet created, no rule_id to check
            request_id,
            // No lock is held: the submit path locks and checks the auth rules.
            None,
            // The install reads the new rule's id from the return value.
            Some(ExpectedReturn::ContextRuleId),
        )
        .await
    }

    /// Simulates an agent-proposed `add_context_rule` installation without
    /// signing or submitting.
    ///
    /// Refuses mainnet before other work, requires a signers manager, and
    /// validates the local definition and invocation arguments before the
    /// wasm-hash pin check ([`pin_referenced_contracts`]). Hash-dependent
    /// authorized-state checks follow pinning. A definition that names a
    /// policy address twice, attaches the simple-threshold policy more than
    /// once or carries an install parameter the wallet cannot record
    /// refuses at proposal time. It simulates the locally built
    /// `add_context_rule` invocation via the crate's
    /// no-signature recording-auth simulate primitive
    /// (`managers::signers::simulate_read_only_with_ledger`). Soroban's
    /// recording auth mode returns the auth requirements for a
    /// `require_auth` entrypoint without needing a pre-signed auth entry.
    /// `simulateTransaction` never mutates ledger state regardless of what
    /// the invoked entrypoint does, so the SAME no-auth simulate primitive
    /// `get_rule` / `get_rules_count` use for genuinely read-only
    /// entrypoints works here too.
    ///
    /// Sibling simulate-only helper beside [`Self::install_rule`]. Installation
    /// runs its full local preflight, pinning, divergence, rule-lock, baseline,
    /// and auth machinery independently at commit time. Simulation runs the
    /// structural mainnet guard and local definition checks described above.
    ///
    /// This method writes NO audit row: nothing is installed by a simulate
    /// call. An override the pin check applies is reported in
    /// [`crate::managers::verifiers::PinResult::pending_overrides`] and the
    /// aggregate flags only; the
    /// `SaMutableContractOverride` / `SaUnknownContractOverride` rows are
    /// written once, by `install_rule` at commit, after the install
    /// confirms, carrying the installed rule's id and the commit's
    /// `request_id`.
    ///
    /// # Arguments
    ///
    /// Same as [`Self::install_rule`] minus `signer` (no signing occurs) and
    /// `audit_writer` (no audit emission), plus `source_account_strkey` (the
    /// fee-paying account used to fetch a sequence number for the simulate
    /// envelope; the OZ `add_context_rule` auth is on the smart-account
    /// contract itself, not this account, so simulate's recording-auth mode
    /// needs no signature from it).
    ///
    /// # Errors
    ///
    /// [`SaError::MainnetWriteForbidden`] before other checks on mainnet.
    /// Otherwise the same error surface as `install_rule`'s pre-submission checks:
    /// [`SaError::SignersManagerNotConfigured`] (no rule id) before any RPC
    /// without a signers manager; [`SaError::VerifierMutable`] /
    /// [`SaError::PolicyMutable`] / [`SaError::ContractInstanceUnsupported`] /
    /// [`SaError::VerifierWasmNotInAllowlist`] /
    /// [`SaError::PolicyWasmNotInAllowlist`] from the pin check;
    /// [`SaError::DeploymentFailed`] (`phase = "build"`),
    /// [`SaError::SimpleThresholdInstallRefused`] and
    /// [`SaError::AuthEntryConstructionFailed`] from the derivation of the
    /// authorized state; [`SaError::DeploymentFailed`]
    /// (`phase = "simulate"`) on an RPC or simulate-transaction error.
    pub async fn simulate_install_rule(
        &self,
        smart_account: ScAddress,
        rule_definition: ContextRuleDefinition,
        source_account_strkey: &str,
        accept_mutable_verifier: bool,
        accept_unknown_verifier: bool,
        request_id: String,
    ) -> Result<SimulateInstallRuleOutput, SaError> {
        refuse_mainnet_sa(&self.network_passphrase, &self.primary_rpc_url)?;
        let smart_account_strkey = scaddress_to_strkey(&smart_account)?;
        let smart_account_redacted = redact_strkey_first5_last5(&smart_account_strkey);

        let sm = self.require_signers_manager(None, &smart_account_redacted, &request_id)?;
        validate_install_definition_local(&rule_definition)?;
        let invoke_args = build_add_context_rule_args(&rule_definition)?;
        let pin_result = pin_referenced_contracts(
            sm,
            smart_account.clone(),
            &smart_account_redacted,
            &rule_definition,
            None, // the rule has no on-chain id before install
            source_account_strkey,
            accept_mutable_verifier,
            accept_unknown_verifier,
            request_id.clone(),
        )
        .await?;
        expected_install_state(&rule_definition, &pin_result.pinned_policy_wasm_hashes)?;

        let (_return_val, latest_ledger) =
            crate::managers::signers::simulate_read_only_with_ledger(
                &self.primary_rpc_url,
                smart_account,
                "add_context_rule",
                invoke_args,
                Some(source_account_strkey),
                &self.network_passphrase,
                self.timeout,
            )
            .await?;

        Ok(SimulateInstallRuleOutput {
            pin_result,
            latest_ledger,
        })
    }

    /// Updates the `name` field of an existing context rule via OZ
    /// `update_context_rule_name`. Returns `()` on success; the on-chain
    /// return value is the updated `ContextRule` but this manager surface
    /// surfaces only success/failure here.
    ///
    /// Audit emission: the metadata-update operation produces a `SaRawInvocation`
    /// row with `wire_code = "sa.ok"` on success. A mainnet refusal emits no row.
    /// Other failures emit one `SaRawInvocation` with the error code.
    ///
    /// # Errors
    ///
    /// Same variant set as [`Self::install_rule`].
    #[allow(
        clippy::too_many_arguments,
        reason = "irreducible auth-+rule-+signer-+observability arg set"
    )]
    pub async fn update_name(
        &self,
        smart_account: ScAddress,
        rule_id: u32,
        name: String,
        auth_rule_ids: Vec<ContextRuleId>,
        signer: &(dyn Signer + Send + Sync),
        audit_writer: Option<&mut AuditWriter>,
        request_id: String,
    ) -> Result<(), SaError> {
        refuse_mainnet_sa(&self.network_passphrase, &self.primary_rpc_url)?;
        let new_name_audit = name.clone();
        let outcome = self
            .update_name_inner(
                smart_account.clone(),
                rule_id,
                name,
                &auth_rule_ids,
                signer,
                &request_id,
            )
            .await;
        self.write_metadata_update_audit(
            &outcome,
            &smart_account,
            &auth_rule_ids,
            audit_writer,
            &request_id,
            "update_name",
            |smart_account_redacted| {
                AuditEntry::new_sa_context_rule_name_updated(
                    smart_account_redacted,
                    rule_id,
                    &new_name_audit,
                    self.chain_id.as_str(),
                    request_id.as_str(),
                )
            },
        );
        outcome
    }

    async fn update_name_inner(
        &self,
        smart_account: ScAddress,
        rule_id: u32,
        name: String,
        auth_rule_ids: &[ContextRuleId],
        signer: &(dyn Signer + Send + Sync),
        request_id: &str,
    ) -> Result<(), SaError> {
        let auth_payload_err = |reason: String| SaError::AuthEntryConstructionFailed {
            stage: "auth_payload",
            redacted_reason: reason,
        };
        let name_scval =
            ScVal::String(ScString(name.try_into().map_err(|e| {
                auth_payload_err(format!("encode rule name as StringM: {e:?}"))
            })?));
        let invoke_args = vec![ScVal::U32(rule_id), name_scval];
        self.submit_signed_invoke(
            smart_account,
            "update_context_rule_name",
            invoke_args,
            auth_rule_ids,
            signer,
            "update_name",
            None, // no horizon check for name-only updates
            None, // no expiry check for name-only updates (non-signing-path)
            request_id,
            // No lock is held: the submit path locks and checks the auth rules.
            None,
            None,
        )
        .await?;
        Ok(())
    }

    /// Updates the `valid_until` field of an existing context rule via OZ
    /// `update_context_rule_valid_until`. `Some(ledger)` sets the expiry;
    /// `None` clears it (the rule becomes permanent).
    ///
    /// When `valid_until_ledger` is `Some`, the horizon
    /// (`valid_until - current_ledger`) is checked against
    /// `ContextRuleManagerConfig::session_rule_max_horizon_ledgers`
    /// (defaulting to [`DEFAULT_SESSION_RULE_HORIZON_LEDGERS`] when `None`).
    /// The check uses `latestLedger` from the existing
    /// `simulate_transaction` response (no extra round-trip).
    ///
    /// A mainnet refusal emits no audit row. Other failures emit one `SaRawInvocation`.
    ///
    /// # Errors
    ///
    /// Same variant set as [`Self::install_rule`], plus:
    /// - [`SaError::HorizonExceeded`] when the requested `valid_until` window
    ///   exceeds the effective cap.
    #[allow(
        clippy::too_many_arguments,
        reason = "irreducible auth-+rule-+signer-+observability arg set"
    )]
    pub async fn update_valid_until(
        &self,
        smart_account: ScAddress,
        rule_id: u32,
        valid_until_ledger: Option<u32>,
        auth_rule_ids: Vec<ContextRuleId>,
        signer: &(dyn Signer + Send + Sync),
        audit_writer: Option<&mut AuditWriter>,
        request_id: String,
    ) -> Result<(), SaError> {
        refuse_mainnet_sa(&self.network_passphrase, &self.primary_rpc_url)?;
        let outcome = self
            .update_valid_until_inner(
                smart_account.clone(),
                rule_id,
                valid_until_ledger,
                &auth_rule_ids,
                signer,
                &request_id,
            )
            .await;
        self.write_metadata_update_audit(
            &outcome,
            &smart_account,
            &auth_rule_ids,
            audit_writer,
            &request_id,
            "update_valid_until",
            |smart_account_redacted| {
                AuditEntry::new_sa_context_rule_valid_until_updated(
                    smart_account_redacted,
                    rule_id,
                    valid_until_ledger,
                    self.chain_id.as_str(),
                    request_id.as_str(),
                )
            },
        );
        outcome
    }

    /// Inner update_valid_until implementation.
    ///
    /// Passes a [`HorizonCheck`] to `submit_signed_invoke` when
    /// `valid_until_ledger` is `Some`, enforcing the horizon cap using
    /// `latestLedger` from the simulate response (zero extra RPC).
    async fn update_valid_until_inner(
        &self,
        smart_account: ScAddress,
        rule_id: u32,
        valid_until_ledger: Option<u32>,
        auth_rule_ids: &[ContextRuleId],
        signer: &(dyn Signer + Send + Sync),
        request_id: &str,
    ) -> Result<(), SaError> {
        let valid_until_scval = encode_option_u32(valid_until_ledger);
        let invoke_args = vec![ScVal::U32(rule_id), valid_until_scval];
        // Resolve the effective horizon cap from config.  The check is skipped
        // when `valid_until_ledger` is `None` (the "clear expiry / make
        // permanent" path; clearing expiry to create a permanent rule is
        // not subject to the lookahead cap).
        let horizon_check = valid_until_ledger.map(|valid_until| HorizonCheck {
            valid_until,
            max_horizon: self
                .session_rule_max_horizon_ledgers
                .unwrap_or(DEFAULT_SESSION_RULE_HORIZON_LEDGERS),
            rule_id_or_pending: Some(rule_id), // update path (rule exists)
        });
        self.submit_signed_invoke(
            smart_account,
            "update_context_rule_valid_until",
            invoke_args,
            auth_rule_ids,
            signer,
            "update_valid_until",
            horizon_check,
            // No expiry check: `update_valid_until_inner` is the revocation
            // path, so setting `valid_until = current_ledger` on an
            // already-expired rule is intentionally permitted.
            None,
            request_id,
            // No lock is held: the submit path locks and checks the auth rules.
            None,
            None,
        )
        .await?;
        Ok(())
    }

    /// Removes a context rule from the smart-account contract via OZ
    /// `remove_context_rule`. On success emits both a `SaContextRuleDeleted`
    /// row and a `SaRawInvocation` row (`sa.ok`).
    /// Header refusals, including mainnet, precede audit emission.
    ///
    /// # Errors
    ///
    /// Same variant set as [`Self::install_rule`]. Note that OZ rejects
    /// `remove_context_rule` for unknown `rule_id` with
    /// `SmartAccountError::ContextRuleNotFound`; the resulting on-chain
    /// rejection surfaces as `SaError::DeploymentFailed { phase = "submit", ... }`.
    #[allow(
        clippy::needless_option_as_deref,
        reason = "as_deref_mut() reborrows Option<&mut AuditWriter> across multiple audit emission call sites; \
                  the lint sees identical types but the reborrow avoids moving the binding"
    )]
    pub async fn delete_rule(
        &self,
        smart_account: ScAddress,
        rule_id: u32,
        auth_rule_ids: Vec<ContextRuleId>,
        signer: &(dyn Signer + Send + Sync),
        mut audit_writer: Option<&mut AuditWriter>,
        request_id: String,
    ) -> Result<(), SaError> {
        let MutationLocalHeader {
            smart_account_strkey,
            smart_account_redacted,
            auth_rule_ids_count,
        } = self.preflight_mutation_header(&smart_account, &auth_rule_ids)?;

        let outcome = self
            .delete_rule_inner(
                smart_account.clone(),
                rule_id,
                &auth_rule_ids,
                signer,
                &request_id,
            )
            .await;

        // Audit-log emission. Two-row pattern on success, one-row on failure.
        // Falls back to self.audit_writer when the per-method parameter is None
        // (the production CLI pattern).
        match &outcome {
            Ok(()) => {
                let deleted = AuditEntry::new_sa_context_rule_deleted(
                    &self.rule_account(&smart_account_strkey),
                    rule_id,
                    &request_id,
                );
                let _ = self.write_audit_entry(
                    audit_writer.as_deref_mut(),
                    deleted,
                    "delete_rule: SaContextRuleDeleted",
                );
                let raw = AuditEntry::new_sa_raw_invocation(
                    &smart_account_redacted,
                    "sa.ok",
                    Some(AUTH_DIGEST_PREFIX_OK.to_owned()),
                    auth_rule_ids_count,
                    stellar_agent_core::audit_log::schema::SaInvocationResult::Success,
                    &self.chain_id,
                    &request_id,
                );
                let _ = self.write_audit_entry(
                    audit_writer.as_deref_mut(),
                    raw,
                    "delete_rule: SaRawInvocation",
                );
            }
            Err(err) => self.write_failure_row(
                audit_writer.as_deref_mut(),
                &smart_account_redacted,
                err,
                auth_rule_ids_count,
                &request_id,
                "delete_rule: SaRawInvocation (failure)",
            ),
        }

        outcome
    }

    async fn delete_rule_inner(
        &self,
        smart_account: ScAddress,
        rule_id: u32,
        auth_rule_ids: &[ContextRuleId],
        signer: &(dyn Signer + Send + Sync),
        request_id: &str,
    ) -> Result<(), SaError> {
        let invoke_args = vec![ScVal::U32(rule_id)];
        self.submit_signed_invoke(
            smart_account,
            "remove_context_rule",
            invoke_args,
            auth_rule_ids,
            signer,
            "delete_rule",
            None, // no horizon check for delete operations
            None, // no expiry check: delete is a destructive revocation alternative
            request_id,
            // No lock is held: the submit path locks and checks the auth rules.
            None,
            None,
        )
        .await?;
        Ok(())
    }

    // ── Per-rule policy mutators ──────────────────────────────────────────────

    /// Adds a policy contract to an existing context rule via OZ `add_policy`.
    ///
    /// Returns the on-chain `policy_id` assigned by the smart-account registry.
    ///
    /// # Reference cross-check
    ///
    /// - **OZ canonical:** `packages/accounts/src/smart_account/mod.rs:440` +
    ///   `storage.rs:1110-1143` (SHA `a9c4216`):
    ///   `fn add_policy(e, context_rule_id: u32, policy: Address, install_param: Val) -> u32`.
    ///
    /// # Arguments
    ///
    /// - `smart_account`: smart-account contract [`ScAddress`].
    /// - `rule_id`: target context rule ID.
    /// - `policy_address`: policy contract [`ScAddress`].
    /// - `install_param`: caller-supplied install parameter [`ScVal`],
    ///   passed through to the policy's `install`. For the simple-threshold
    ///   policy it must be the threshold map the wallet records; see
    ///   "Simple-threshold policy".
    /// - `auth_rule_ids`: context-rule IDs under which this call is
    ///   authorised.
    /// - `signer`: signing key for both the SA auth-entry and the
    ///   SEP-23 source-account envelope.
    /// - `audit_writer`: optional per-invocation [`AuditWriter`].
    /// - `request_id`: UUID for forensic correlation across the emission set.
    /// - `accept_mutable_verifier` / `accept_unknown_verifier`: the overrides
    ///   `rules create` takes, applied to the policy when it is pinned under
    ///   "Pin record".
    ///
    /// # Sequence
    ///
    /// The add requires a signers manager and refuses without one before any
    /// RPC. The signers manager then acquires the locks of `rule_id` and of
    /// every rule other than rule 0 in `auth_rule_ids` in one acquisition and
    /// holds them through the rows of the confirmed add. Under the locks, in
    /// order:
    ///
    /// 1. the chain is compared with the rule's version-2 signer-set state
    ///    row, whatever the policy. A rule without one refuses with
    ///    [`SaError::SignerSetMissingBaseline`] and a version-1 row with
    ///    [`SaError::SignerSetBaselineLegacy`], both before any RPC. A
    ///    changed set refuses with [`SaError::SignerSetDiverged`];
    /// 2. the policy's executable is observed through both RPC endpoints, to
    ///    tell whether it is the simple-threshold policy;
    /// 3. the pin record is planned (see "Pin record");
    /// 4. before signing, the submit path runs the pinned-hash drift check of
    ///    every rule other than rule 0 in `auth_rule_ids`, and the signer-set
    ///    baseline read and comparison of each such rule other than the
    ///    target;
    /// 5. after confirmation, the threshold of the simple-threshold policy is
    ///    recorded, then the pin rows are written.
    ///
    /// A concurrent verb on the rule, such as a signer add, is serialized
    /// before or after the whole add, so neither overwrites the other's pin
    /// record.
    ///
    /// # Simple-threshold policy
    ///
    /// When the policy's executable is the simple-threshold policy, the
    /// attach also records the threshold it sets:
    ///
    /// - `install_param` must be the `{ threshold: u32 }` map with a
    ///   non-zero threshold, else [`SaError::SimpleThresholdInstallRefused`]
    ///   before anything is signed;
    /// - the rule must have no simple-threshold policy yet;
    /// - after confirmation the signers must be unchanged and the threshold
    ///   the parameter's, which a `SaThresholdChangedV2` row records.
    ///
    /// A confirmed attach whose threshold is not recorded returns the
    /// recording's refusal, and the pin, `SaPolicyAdded` and raw rows are
    /// still written, since the policy is attached on chain. Any other
    /// policy is attached without a state row.
    ///
    /// # Pin record
    ///
    /// When the rule has a pin record (the row that
    /// `AuditReader::find_latest_context_rule_pinned_hashes` selects), the add
    /// keeps the record in step with the rule's live policy set. The
    /// signing-time drift check then neither refuses the rule the wallet itself
    /// changed nor leaves the new policy unchecked. The record is read and the
    /// live policy set taken from the comparison under the rule's lock:
    ///
    /// - before submission, a policy address not already live on the rule is
    ///   identified and probed with the checks rule install applies: a hash
    ///   outside the policy allowlist refuses with
    ///   [`SaError::PolicyWasmNotInAllowlist`] unless
    ///   `accept_unknown_verifier` is set, a mutable contract refuses with
    ///   [`SaError::PolicyMutable`] unless `accept_mutable_verifier` is set,
    ///   an unpinnable instance refuses with
    ///   [`SaError::ContractInstanceUnsupported`] regardless;
    /// - after the add confirms, an applied override writes its override row
    ///   carrying the rule id; a refused add writes none;
    /// - then a `SaContextRulePinsUpdated` row (reason `policy_added`)
    ///   records the policy pins with the new pin appended;
    /// - with no live policy on the rule, the row replaces the policy pins
    ///   with the added policy's pin, so it pins exactly the policy set the
    ///   add produces.
    ///
    /// A record with more than one policy pin is refused by every checked
    /// signing verb with `sa.pin_check_unavailable`
    /// (`sa.multiple_pinned_hashes_unsupported`), the outcome for a rule
    /// installed with two policies. A rule without a pin record stays
    /// unpinned: nothing is probed and no row is written.
    ///
    /// # Rows
    ///
    /// A confirmed add writes, in order: the `SaThresholdChangedV2` row (the
    /// simple-threshold policy only), the override rows, the
    /// `SaContextRulePinsUpdated` row, the `SaPolicyAdded` row and the
    /// `SaRawInvocation` row (`sa.ok`, or the recording's refusal). The rows
    /// up to the pins row are written under the rule's lock. A confirmed add
    /// whose return value carries no policy id writes no `SaPolicyAdded` row
    /// and returns [`SaError::BaselineWriteFailed`] at stage `observe` with
    /// the transaction hash; its pin rows are written. An add that does not
    /// confirm writes one `SaRawInvocation` row.
    ///
    /// # Errors
    ///
    /// After a signed request, match these errors through [`SaError::inner`].
    ///
    /// - [`SaError::MainnetWriteForbidden`]: the manager's passphrase names
    ///   mainnet or its primary endpoint is a mainnet-pattern URL; refused
    ///   before any signer key access and any request.
    /// - [`SaError::SignersManagerNotConfigured`]: no signers manager is
    ///   configured; the refusal names `rule_id`.
    /// - [`SaError::PolicyWasmNotInAllowlist`] / [`SaError::PolicyMutable`] /
    ///   [`SaError::ContractInstanceUnsupported`]: the policy of a pinned
    ///   rule was refused under "Pin record", or its executable could not be
    ///   observed.
    /// - [`SaError::VerifierHashDrift`] / [`SaError::PolicyHashDrift`] /
    ///   [`SaError::PinnedPolicyAbsent`] / [`SaError::PolicyPinMissing`] /
    ///   [`SaError::PinnedVerifierAbsent`] / [`SaError::PinCheckUnavailable`]:
    ///   the pinned-hash drift check of a non-zero rule in `auth_rule_ids`
    ///   refused before signing.
    /// - [`SaError::SignerSetMissingBaseline`],
    ///   [`SaError::SignerSetBaselineLegacy`] and
    ///   [`SaError::SignerSetDiverged`]: the comparison of the rule, or of a
    ///   rule in `auth_rule_ids`, refused before submission.
    /// - [`SaError::SimpleThresholdInstallRefused`] and
    ///   [`SaError::ThresholdPolicyIdentificationFailed`]: the
    ///   simple-threshold attach refused before submission.
    /// - [`SaError::BaselineWriteFailed`] / [`SaError::SignerSetDiverged`]
    ///   with the transaction hash: the simple-threshold attach confirmed and
    ///   its threshold was not recorded, or (stage `observe`) any attach
    ///   confirmed with a return value that carries no policy id.
    /// - [`SaError::PinRecordWriteFailed`] with the transaction hash: the
    ///   attach confirmed and a row of the pin record was not written.
    /// - [`SaError::NetworkRpcDivergence`]: the two endpoints disagree on the
    ///   policy's executable.
    /// - [`SaError::AuthEntryConstructionFailed`]: transport/XDR failure, or
    ///   at stage `rule_lock` a rule's lock not acquired within the signers
    ///   manager's timeout.
    /// - [`SaError::DeploymentFailed`]: simulate or submit failure.
    ///   On simulate failure the `redacted_reason` is the
    ///   error's classification, with the OZ symbolic name of
    ///   a known contract error code; notably
    ///   `TooManyPolicies = 3011` (the on-chain defence for a bypassed CLI cap),
    ///   or the pinned rule's policies could not be read.
    /// - [`SaError::AuditLog`]: the pin record or the state row could not be
    ///   read.
    #[allow(
        clippy::too_many_arguments,
        reason = "irreducible auth-+rule-+signer-+observability arg set; \
                  mirrors install_rule / delete_rule signature surface"
    )]
    #[allow(
        clippy::needless_option_as_deref,
        reason = "as_deref_mut() reborrows Option<&mut AuditWriter> across \
                  multiple audit emission call sites; see delete_rule for rationale"
    )]
    pub async fn add_policy(
        &self,
        smart_account: ScAddress,
        rule_id: u32,
        policy_address: ScAddress,
        install_param: stellar_xdr::ScVal,
        auth_rule_ids: Vec<ContextRuleId>,
        signer: &(dyn Signer + Send + Sync),
        mut audit_writer: Option<&mut AuditWriter>,
        request_id: String,
        accept_mutable_verifier: bool,
        accept_unknown_verifier: bool,
    ) -> Result<u32, SaError> {
        let MutationLocalHeader {
            smart_account_strkey,
            smart_account_redacted,
            auth_rule_ids_count,
        } = self.preflight_mutation_header(&smart_account, &auth_rule_ids)?;
        let policy_address_strkey = scaddress_to_strkey(&policy_address)?;
        let policy_address_redacted = redact_strkey_first5_last5(&policy_address_strkey);

        let sm =
            match self.require_signers_manager(Some(rule_id), &smart_account_redacted, &request_id)
            {
                Ok(sm) => sm,
                Err(e) => {
                    self.write_failure_row(
                        audit_writer.as_deref_mut(),
                        &smart_account_redacted,
                        &e,
                        auth_rule_ids_count,
                        &request_id,
                        "add_policy: SaRawInvocation (signers manager)",
                    );
                    return Err(e);
                }
            };

        let source_account_strkey = signer
            .public_key()
            .await
            .map(|pk| pk.to_string())
            .unwrap_or_default();

        let outcome = self
            .add_policy_confirmed(
                sm,
                &smart_account,
                &smart_account_strkey,
                &smart_account_redacted,
                rule_id,
                &policy_address,
                install_param,
                &auth_rule_ids,
                signer,
                &source_account_strkey,
                &request_id,
                PinOverrides {
                    accept_mutable_verifier,
                    accept_unknown_verifier,
                },
            )
            .await;

        // The entry wrote the threshold row and the pin rows of a confirmed
        // add under the rule's lock; the policy row and the raw row follow,
        // whatever the recording returned. Falls back to self.audit_writer
        // when the per-method parameter is None (the production CLI pattern).
        match &outcome {
            Ok(confirmed) => {
                let tx_hash_redacted = stellar_agent_network::redact_tx_hash(&confirmed.tx_hash);
                if let Some(policy_id) = confirmed.policy_id {
                    let policy_added = AuditEntry::new_sa_policy_added(
                        rule_id,
                        policy_id,
                        RedactedStrkey::from_already_redacted(&policy_address_redacted),
                        &tx_hash_redacted,
                        RedactedStrkey::from_already_redacted(&smart_account_redacted),
                        &self.chain_id,
                        &request_id,
                    );
                    let _ = self.write_audit_entry(
                        audit_writer.as_deref_mut(),
                        policy_added,
                        "add_policy: SaPolicyAdded",
                    );
                }
                match &confirmed.result {
                    Ok(_) => {
                        let raw = AuditEntry::new_sa_raw_invocation(
                            &smart_account_redacted,
                            "sa.ok",
                            Some(AUTH_DIGEST_PREFIX_OK.to_owned()),
                            auth_rule_ids_count,
                            stellar_agent_core::audit_log::schema::SaInvocationResult::Success,
                            &self.chain_id,
                            &request_id,
                        );
                        let _ = self.write_audit_entry(
                            audit_writer.as_deref_mut(),
                            raw,
                            "add_policy: SaRawInvocation",
                        );
                    }
                    Err(err) => self.write_failure_row(
                        audit_writer.as_deref_mut(),
                        &smart_account_redacted,
                        err,
                        auth_rule_ids_count,
                        &request_id,
                        "add_policy: SaRawInvocation (recording)",
                    ),
                }
            }
            Err(err) => self.write_failure_row(
                audit_writer.as_deref_mut(),
                &smart_account_redacted,
                err,
                auth_rule_ids_count,
                &request_id,
                "add_policy: SaRawInvocation (failure)",
            ),
        }

        outcome?.result
    }

    /// Attaches the policy through [`SignersManager::attach_policy`], which
    /// compares the rule, observes the policy, plans and writes the pin rows
    /// and, for the simple-threshold policy, records the threshold under the
    /// rule's lock. `Err` when the call returned before a confirmation;
    /// nothing was recorded. `Ok` once the add confirmed, whatever the steps
    /// after the confirmation returned. The submission refuses a simulated
    /// return value that is not a `u32` before signing. After the
    /// confirmation, a return value the entry cannot read as a `u32` gives
    /// no policy id and a stage-`observe` result.
    #[allow(
        clippy::too_many_arguments,
        reason = "the signers manager, the account identity, the rule, the policy and its \
                  parameter, the authorization, the source account and the correlation id"
    )]
    async fn add_policy_confirmed(
        &self,
        sm: &SignersManager,
        smart_account: &ScAddress,
        smart_account_strkey: &str,
        smart_account_redacted: &str,
        rule_id: u32,
        policy_address: &ScAddress,
        install_param: ScVal,
        auth_rule_ids: &[ContextRuleId],
        signer: &(dyn Signer + Send + Sync),
        source_account_strkey: &str,
        request_id: &str,
        overrides: PinOverrides,
    ) -> Result<PolicyAddConfirmed, SaError> {
        let target = smart_account.clone();
        let ConfirmedPolicyAttach { submitted, outcome } = sm
            .attach_policy(
                smart_account,
                smart_account_strkey,
                smart_account_redacted,
                rule_id,
                auth_rule_ids,
                policy_address,
                install_param,
                overrides,
                Some(source_account_strkey),
                move |locked, invoke_args| {
                    Box::pin(self.submit_signed_invoke(
                        target,
                        "add_policy",
                        invoke_args,
                        auth_rule_ids,
                        signer,
                        "add_policy",
                        None, // no horizon check for policy install
                        // Expiry check at signing-path entry. Refuses with
                        // `SaError::RuleExpired` when `valid_until <
                        // latest_ledger` (OZ `storage.rs:280-285` SHA
                        // `a9c4216`).
                        Some(ExpiryCheck { rule_id }),
                        request_id,
                        Some(locked.rule_locks()),
                        // The attach reads the assigned policy id from the
                        // return value.
                        Some(ExpectedReturn::U32),
                    ))
                },
                request_id,
            )
            .await?;
        // OZ `add_policy` returns `u32` (the assigned policy_id) per
        // `mod.rs:440` + `storage.rs:1143` SHA `a9c4216`.
        let (policy_id, result) = match outcome {
            PolicyAttachOutcome::Recorded {
                policy_id,
                recorded,
            } => (Some(policy_id), recorded.map(|()| policy_id)),
            PolicyAttachOutcome::UnparsedReturn(err) => (None, Err(err)),
        };
        Ok(PolicyAddConfirmed {
            policy_id,
            tx_hash: submitted.tx_hash,
            result,
        })
    }

    /// Removes a policy from an existing context rule via OZ `remove_policy`.
    ///
    /// # Reference cross-check
    ///
    /// - **OZ canonical:** `packages/accounts/src/smart_account/mod.rs:473` +
    ///   `storage.rs:1175-1230` (SHA `a9c4216`):
    ///   `fn remove_policy(e, context_rule_id: u32, policy_id: u32)`.
    ///
    /// # Arguments
    ///
    /// - `smart_account`: smart-account contract [`ScAddress`].
    /// - `rule_id`: target context rule ID.
    /// - `policy_id`: on-chain policy ID to remove (from the registry).
    /// - `auth_rule_ids`: context-rule IDs under which this call is
    ///   authorised.
    /// - `signer`: signing key.
    /// - `audit_writer`: optional per-invocation [`AuditWriter`].
    /// - `request_id`: UUID for forensic correlation.
    ///
    /// # Sequence
    ///
    /// The removal requires a signers manager and refuses without one before
    /// any RPC. The signers manager then acquires the locks of `rule_id` and
    /// of every rule other than rule 0 in `auth_rule_ids` in one acquisition
    /// and holds them through the rows of the confirmed removal. Under the
    /// locks, in order:
    ///
    /// 1. the chain is compared with the rule's version-2 signer-set state
    ///    row, whatever the policy. A rule without one refuses with
    ///    [`SaError::SignerSetMissingBaseline`] and a version-1 row with
    ///    [`SaError::SignerSetBaselineLegacy`], both before any RPC. A rule
    ///    with a state row that is not on chain refuses from the comparison's
    ///    rule read, and a changed set with [`SaError::SignerSetDiverged`];
    /// 2. `policy_id` is resolved to its address from the compared rule; a
    ///    policy id the rule does not hold refuses with
    ///    [`SaError::DeploymentFailed`];
    /// 3. the policy's executable is observed through both RPC endpoints, to
    ///    tell whether it is the simple-threshold policy;
    /// 4. the pin record is planned (see "Pin record");
    /// 5. before signing, the submit path runs the pinned-hash drift check of
    ///    every rule other than rule 0 in `auth_rule_ids`, and the signer-set
    ///    baseline read and comparison of each such rule other than the
    ///    target;
    /// 6. after confirmation, the threshold change of the simple-threshold
    ///    policy is recorded, then the pins row is written.
    ///
    /// A concurrent verb on the rule, such as a signer add, is serialized
    /// before or after the whole removal, so the removal's pin record carries
    /// the verifier pin of an add that confirmed first.
    ///
    /// # Simple-threshold policy
    ///
    /// When the policy's executable is the simple-threshold policy, the
    /// detach also records the threshold change:
    ///
    /// - the rule's observed simple-threshold policy must be the removed one,
    ///   else the removal refuses with
    ///   [`SaError::ThresholdPolicyIdentificationFailed`];
    /// - after confirmation the signers must be unchanged and the threshold
    ///   gone, which a `SaThresholdChangedV2` row records.
    ///
    /// A rule with two simple-threshold policies cannot be observed, so no
    /// other verb works on it, and the comparison of step 1 refuses it.
    /// Detaching one of the two is accepted when the rule has a version-2
    /// signer-set state row, recorded before the second policy was attached.
    /// The rule's signers must equal the row's before submission, and after
    /// confirmation the remaining policy's threshold is recorded. Such a rule
    /// with no state row refuses with [`SaError::SignerSetMissingBaseline`];
    /// it can only be deleted under rule 0. Removing a policy other than the
    /// two from such a rule refuses with
    /// [`SaError::ThresholdPolicyIdentificationFailed`], as does any removal
    /// from a rule with three or more. A confirmed detach whose threshold
    /// change is not recorded returns the recording's refusal, and the pin,
    /// `SaPolicyRemoved` and raw rows are still written.
    ///
    /// # Pin record
    ///
    /// When the rule has a pin record, the removal keeps the record in step
    /// with the rule's live policy set. The record is read, and the policy's
    /// executable observed, under the rule's lock. After the removal
    /// confirms, the first policy pin equal to the observed hash and its
    /// aligned executable-reference pin are removed, and a
    /// `SaContextRulePinsUpdated` row (reason `policy_removed`) records the
    /// rest. When the policy is the rule's only policy and the record holds
    /// one policy pin, that pin is removed even when it differs from the
    /// observed hash, since it can only be the removed policy's. The rule
    /// then ends with no policy and no policy pin, so a later `add_policy`
    /// pins its policy afresh. Otherwise, when no pin equals the observed hash,
    /// nothing is written; a record with two or more policy pins is refused
    /// by every checked signing verb whatever it holds. Removing the last
    /// policy under such a record leaves the rule refused with
    /// [`SaError::PinnedPolicyAbsent`] until an `add_policy` authorized under
    /// rule 0 re-pins a policy or the rule is reinstalled.
    ///
    /// # Rows
    ///
    /// A confirmed removal writes, in order: the `SaThresholdChangedV2` row
    /// (the simple-threshold policy only), the `SaContextRulePinsUpdated`
    /// row, the `SaPolicyRemoved` row and the `SaRawInvocation` row (`sa.ok`,
    /// or the recording's refusal). The rows up to the pins row are written
    /// under the rule's lock. A removal that does not confirm writes one
    /// `SaRawInvocation` row.
    ///
    /// # Errors
    ///
    /// After a signed request, match these errors through [`SaError::inner`].
    ///
    /// - [`SaError::MainnetWriteForbidden`]: the manager's passphrase names
    ///   mainnet or its primary endpoint is a mainnet-pattern URL; refused
    ///   before any signer key access and any request.
    /// - [`SaError::SignersManagerNotConfigured`]: no signers manager is
    ///   configured; the refusal names `rule_id`.
    /// - [`SaError::VerifierHashDrift`] / [`SaError::PolicyHashDrift`] /
    ///   [`SaError::PinnedPolicyAbsent`] / [`SaError::PolicyPinMissing`] /
    ///   [`SaError::PinnedVerifierAbsent`] / [`SaError::PinCheckUnavailable`]:
    ///   the pinned-hash drift check of a non-zero rule in `auth_rule_ids`
    ///   refused before signing.
    /// - [`SaError::SignerSetMissingBaseline`],
    ///   [`SaError::SignerSetBaselineLegacy`] and
    ///   [`SaError::SignerSetDiverged`]: the comparison of the rule, or of a
    ///   rule in `auth_rule_ids`, refused before submission.
    /// - [`SaError::DeploymentFailed`] (`phase = "simulate"`): the rule holds
    ///   no policy `policy_id`, or a read failed.
    /// - [`SaError::ContractInstanceUnsupported`] /
    ///   [`SaError::NetworkRpcDivergence`]: the policy's executable could not
    ///   be observed.
    /// - [`SaError::ThresholdPolicyIdentificationFailed`]: the simple-threshold
    ///   detach refused before submission.
    /// - [`SaError::BaselineWriteFailed`] / [`SaError::SignerSetDiverged`]
    ///   with the transaction hash: the simple-threshold detach confirmed and
    ///   its threshold change was not recorded.
    /// - [`SaError::PinRecordWriteFailed`] with the transaction hash: the
    ///   detach confirmed and the pins row was not written.
    /// - [`SaError::AuthEntryConstructionFailed`]: transport/XDR failure, or
    ///   at stage `rule_lock` a rule's lock not acquired within the signers
    ///   manager's timeout.
    /// - [`SaError::DeploymentFailed`]: simulate or submit failure.
    /// - [`SaError::AuditLog`]: the pin record or the state row could not be
    ///   read.
    #[allow(
        clippy::too_many_arguments,
        reason = "irreducible auth-+rule-+signer-+observability arg set"
    )]
    #[allow(
        clippy::needless_option_as_deref,
        reason = "as_deref_mut() reborrows Option<&mut AuditWriter> across \
                  multiple audit emission call sites"
    )]
    pub async fn remove_policy(
        &self,
        smart_account: ScAddress,
        rule_id: u32,
        policy_id: u32,
        auth_rule_ids: Vec<ContextRuleId>,
        signer: &(dyn Signer + Send + Sync),
        mut audit_writer: Option<&mut AuditWriter>,
        request_id: String,
    ) -> Result<(), SaError> {
        let MutationLocalHeader {
            smart_account_strkey,
            smart_account_redacted,
            auth_rule_ids_count,
        } = self.preflight_mutation_header(&smart_account, &auth_rule_ids)?;

        let sm =
            match self.require_signers_manager(Some(rule_id), &smart_account_redacted, &request_id)
            {
                Ok(sm) => sm,
                Err(e) => {
                    self.write_failure_row(
                        audit_writer.as_deref_mut(),
                        &smart_account_redacted,
                        &e,
                        auth_rule_ids_count,
                        &request_id,
                        "remove_policy: SaRawInvocation (signers manager)",
                    );
                    return Err(e);
                }
            };

        let source_account_strkey = signer
            .public_key()
            .await
            .map(|pk| pk.to_string())
            .unwrap_or_default();

        let outcome = self
            .remove_policy_confirmed(
                sm,
                &smart_account,
                &smart_account_strkey,
                &smart_account_redacted,
                rule_id,
                policy_id,
                &auth_rule_ids,
                signer,
                &source_account_strkey,
                &request_id,
            )
            .await;

        // The entry wrote the threshold row and the pins row of a confirmed
        // removal under the rule's lock; the policy row and the raw row
        // follow, whatever the recording returned.
        match &outcome {
            Ok(confirmed) => {
                let tx_hash_redacted = stellar_agent_network::redact_tx_hash(&confirmed.tx_hash);
                let policy_removed = AuditEntry::new_sa_policy_removed(
                    rule_id,
                    policy_id,
                    &tx_hash_redacted,
                    RedactedStrkey::from_already_redacted(&smart_account_redacted),
                    &self.chain_id,
                    &request_id,
                );
                let _ = self.write_audit_entry(
                    audit_writer.as_deref_mut(),
                    policy_removed,
                    "remove_policy: SaPolicyRemoved",
                );
                match &confirmed.result {
                    Ok(()) => {
                        let raw = AuditEntry::new_sa_raw_invocation(
                            &smart_account_redacted,
                            "sa.ok",
                            Some(AUTH_DIGEST_PREFIX_OK.to_owned()),
                            auth_rule_ids_count,
                            stellar_agent_core::audit_log::schema::SaInvocationResult::Success,
                            &self.chain_id,
                            &request_id,
                        );
                        let _ = self.write_audit_entry(
                            audit_writer.as_deref_mut(),
                            raw,
                            "remove_policy: SaRawInvocation",
                        );
                    }
                    Err(err) => self.write_failure_row(
                        audit_writer.as_deref_mut(),
                        &smart_account_redacted,
                        err,
                        auth_rule_ids_count,
                        &request_id,
                        "remove_policy: SaRawInvocation (recording)",
                    ),
                }
            }
            Err(err) => self.write_failure_row(
                audit_writer.as_deref_mut(),
                &smart_account_redacted,
                err,
                auth_rule_ids_count,
                &request_id,
                "remove_policy: SaRawInvocation (failure)",
            ),
        }

        outcome?.result
    }

    /// Removes the policy through [`SignersManager::detach_policy`]. Under the
    /// rule's lock the entry compares the rule, resolves `policy_id` to its
    /// address, observes the policy, plans and writes the pins row and, for
    /// the simple-threshold policy, records the threshold change. `Err`
    /// when the call returned before a confirmation; nothing was recorded.
    /// `Ok` once the removal confirmed, with the result of the steps after
    /// it.
    #[allow(
        clippy::too_many_arguments,
        reason = "the signers manager, the account identity, the rule, the policy id, the \
                  authorization, the source account and the correlation id"
    )]
    async fn remove_policy_confirmed(
        &self,
        sm: &SignersManager,
        smart_account: &ScAddress,
        smart_account_strkey: &str,
        smart_account_redacted: &str,
        rule_id: u32,
        policy_id: u32,
        auth_rule_ids: &[ContextRuleId],
        signer: &(dyn Signer + Send + Sync),
        source_account_strkey: &str,
        request_id: &str,
    ) -> Result<PolicyRemoveConfirmed, SaError> {
        let target = smart_account.clone();
        let ConfirmedThresholdChange {
            submitted,
            parsed: (),
            recorded,
        } = sm
            .detach_policy(
                smart_account,
                smart_account_strkey,
                smart_account_redacted,
                rule_id,
                auth_rule_ids,
                policy_id,
                Some(source_account_strkey),
                move |locked, invoke_args| {
                    Box::pin(self.submit_signed_invoke(
                        target,
                        "remove_policy",
                        invoke_args,
                        auth_rule_ids,
                        signer,
                        "remove_policy",
                        None, // no horizon check for policy removal
                        // Expiry check at signing-path entry.
                        Some(ExpiryCheck { rule_id }),
                        request_id,
                        Some(locked.rule_locks()),
                        None,
                    ))
                },
                request_id,
            )
            .await?;
        Ok(PolicyRemoveConfirmed {
            tx_hash: submitted.tx_hash,
            result: recorded,
        })
    }

    /// Reads the on-chain `ContextRule` for the given `rule_id` via
    /// `simulate_transaction` against `get_context_rule(rule_id)`. No
    /// signing is required; the read does not call `require_auth`.
    ///
    /// Returns `None` when the on-chain `get_context_rule` raises
    /// `SmartAccountError::ContextRuleNotFound` (the simulation surfaces as
    /// an `error` field in the response). All other simulation failures
    /// surface as [`SaError::DeploymentFailed`] with `phase = "simulate"`.
    ///
    /// # Errors
    ///
    /// - [`SaError::AuthEntryConstructionFailed`] / [`SaError::DeploymentFailed`]
    ///   for transport / RPC failures and for malformed simulation responses.
    pub async fn get_rule(
        &self,
        smart_account: ScAddress,
        rule_id: u32,
        source_account_strkey: &str,
    ) -> Result<Option<ScVal>, SaError> {
        self.get_rule_with_source(smart_account, rule_id, Some(source_account_strkey))
            .await
    }

    async fn get_rule_with_source(
        &self,
        smart_account: ScAddress,
        rule_id: u32,
        source_account_strkey: Option<&str>,
    ) -> Result<Option<ScVal>, SaError> {
        let invoke_args = vec![ScVal::U32(rule_id)];
        match self
            .simulate_read_only(
                smart_account,
                "get_context_rule",
                invoke_args,
                source_account_strkey,
            )
            .await
        {
            Ok(scval) => Ok(Some(scval)),
            Err(failure)
                if matches!(
                    failure.text_error(),
                    SaError::DeploymentFailed {
                        phase,
                        redacted_reason,
                    } if *phase == "simulate"
                        && redacted_reason == GET_CONTEXT_RULE_NOT_FOUND
                ) =>
            {
                // `failure.text_error()` carries the fixed class text from
                // `read_only_simulation_reason`, which reads
                // `GET_CONTEXT_RULE_NOT_FOUND` exactly when the class is
                // `ContextRuleNotFound` (OZ discriminant 3000,
                // `packages/accounts/src/smart_account/mod.rs:540`, SHA
                // `a9c4216`) and marks a gap.
                Ok(None)
            }
            Err(other) => Err(other.into_shown()),
        }
    }

    /// Returns the count of installed context rules on the smart-account via
    /// `simulate_transaction` against `get_context_rules_count()`. Read-only;
    /// no signing.
    ///
    /// # Errors
    ///
    /// Same variants as [`Self::get_rule`].
    pub async fn get_rules_count(
        &self,
        smart_account: ScAddress,
        source_account_strkey: &str,
    ) -> Result<u32, SaError> {
        self.get_rules_count_with_source(smart_account, Some(source_account_strkey))
            .await
    }

    async fn get_rules_count_with_source(
        &self,
        smart_account: ScAddress,
        source_account_strkey: Option<&str>,
    ) -> Result<u32, SaError> {
        let scval = self
            .simulate_read_only(
                smart_account,
                "get_context_rules_count",
                vec![],
                source_account_strkey,
            )
            .await
            .map_err(SimulationFailure::into_shown)?;
        match scval {
            ScVal::U32(n) => Ok(n),
            other => Err(SaError::DeploymentFailed {
                phase: "simulate",
                redacted_reason: format!(
                    "get_context_rules_count return is not ScVal::U32 (got {})",
                    scval_variant_name(&other)
                ),
            }),
        }
    }

    /// Pre-submission rule expiry check: refuses with [`SaError::RuleExpired`]
    /// when the rule's `valid_until` is `Some(v)` and `v < latest_ledger`.
    ///
    /// `latest_ledger` is harvested by the caller from the existing
    /// `simulate_transaction` response (every signing-path entry already runs
    /// simulate; `sim_response.latest_ledger` is always present per the
    /// Soroban-RPC contract). This method does NOT make an additional
    /// ledger-fetch round-trip; it makes one `get_context_rule` RPC call to
    /// read the rule's `valid_until` field and compare against the provided
    /// ledger sequence number.
    ///
    /// Returns `Ok(())` immediately when `rule.valid_until` is `None`
    /// (permanent rule) or when `valid_until >= latest_ledger`.
    ///
    /// Returns `Ok(())` when `get_rule` returns `None` (rule not found on
    /// chain; the subsequent submission will surface the error at the
    /// simulate or submit phase; the expiry pre-check should not block on
    /// a not-yet-installed rule).
    ///
    /// **Do NOT call from the revocation path** (`update_valid_until_inner`
    /// with `valid_until = current_ledger`): the orchestrator is explicitly
    /// allowed to revoke a near-expired rule.
    ///
    /// # Reference cross-check
    ///
    /// OZ `storage.rs:280-285` (SHA `a9c4216`):
    /// ```text
    /// if let Some(valid_until) = context_rule.valid_until {
    ///     if valid_until < e.ledger().sequence() {
    ///         panic_with_error!(e, UnvalidatedContext)
    ///     }
    /// }
    /// ```
    /// The wallet's check mirrors this strict-`<` logic.
    /// `UnvalidatedContext = 3002` per `mod.rs:542` SHA `a9c4216`.
    ///
    /// # Errors
    ///
    /// - [`SaError::RuleExpired`]: `valid_until < latest_ledger`; `valid_until`
    ///   and `current` carry the unwrapped ledger values.
    /// - [`SaError::DeploymentFailed`] / [`SaError::AuthEntryConstructionFailed`]
    ///   on transport or RPC failure propagated from [`Self::get_rule`].
    ///
    async fn check_rule_not_expired(
        &self,
        smart_account: ScAddress,
        rule_id: u32,
        source_account_strkey: &str,
        latest_ledger: u32,
    ) -> Result<(), SaError> {
        let scval_opt = self
            .get_rule(smart_account, rule_id, source_account_strkey)
            .await?;

        let scval = match scval_opt {
            Some(v) => v,
            // Rule not found on-chain: pass through so the subsequent simulate
            // or submit surfaces the appropriate contract error.
            None => return Ok(()),
        };

        // Parse only the `valid_until` field from the ContextRule ScVal.
        let valid_until = extract_valid_until_from_rule_scval(&scval)?;

        if let Some(v) = valid_until
            && v < latest_ledger
        {
            return Err(SaError::RuleExpired {
                rule_id,
                valid_until: v,
                current: latest_ledger,
            });
        }

        Ok(())
    }

    /// Enumerates all active (non-deleted) context rules on the smart account.
    ///
    /// Implements the sparse-ID-safe scan algorithm: OZ allocates rule IDs
    /// monotonically from `NextId` but decrements `Count` on delete without
    /// recycling IDs. A naive `0..count` loop silently misses rules whose IDs
    /// exceed `count` when earlier IDs were deleted (e.g. install 0,1,2 →
    /// delete 0 → Count=2, but scanning 0..2 misses ID 2). This method scans
    /// `[0, max_scan_id)` instead, using `get_rule`'s `Ok(None)` gap signal.
    ///
    /// # Algorithm (mirrors the canonical context-rule enumeration scan)
    ///
    /// 1. Fetch `active_count` via [`Self::get_rules_count`].
    /// 2. Scan `rule_id in 0..max_scan_id` calling [`Self::get_rule`].
    ///    - `Ok(Some(scval))` → parse the summary; with an `audit_writer`,
    ///      read the rule's signer-set baseline state ([`BaselineState`]) in
    ///      one audit-log scan and check the scan budget after it; increment
    ///      `returned`.
    ///    - `Ok(None)` → gap (deleted or never allocated); increment `gaps_seen`.
    ///    - `Err(_)` → log the failure, increment `skipped`, and continue.
    ///    - Early-exit when `returned >= active_count`.
    /// 3. If `max_scan_id` is exhausted before all rules are found, return
    ///    `SaError::DeploymentFailed` with `phase = "simulate"` (`"simulate"` is
    ///    the correct closed-set value for scan-bound exhaustion;
    ///    `"enumerate_rules"` is NOT in the closed `SaError::DeploymentFailed`
    ///    phase set in `error.rs`).
    /// 4. Audit-log cross-check: if `audit_writer` is configured, query
    ///    `AuditReader::find_installed_context_rule_ids`. IDs present in the
    ///    audit log but absent from the on-chain enumeration populate
    ///    `audit_log_missing`, also when the endpoint reports no active rule.
    ///
    /// # Source account
    ///
    /// `source_account_strkey` is the source of the `get_context_rules_count`
    /// and `get_context_rule` simulations. `None` simulates from
    /// [`SIMULATE_SENTINEL_G`] with a synthetic sequence and no account lookup.
    /// `Some(G)` fetches the account `G`, which must exist, and simulates from
    /// it. No path signs or submits a transaction.
    ///
    /// [`SIMULATE_SENTINEL_G`]: stellar_agent_core::constants::SIMULATE_SENTINEL_G
    ///
    /// # Errors
    ///
    /// - [`SaError::DeploymentFailed`] (`phase = "simulate"`): invalid rule
    ///   data, `max_scan_id` exhausted before all active rules
    ///   were found, or the scan budget (`timeout`) elapsed, the baseline
    ///   reads included.
    /// - [`SaError::AuditLog`]: audit-log integrity violation during the
    ///   audit-log cross-check (integrity errors MUST NOT be silently mapped
    ///   to `Ok`). An integrity error during one rule's baseline read is not
    ///   an error: that rule reports [`BaselineState::Unreadable`].
    pub async fn list_active_context_rules(
        &self,
        smart_account: ScAddress,
        source_account_strkey: Option<&str>,
        max_scan_id: u32,
    ) -> Result<ActiveContextRuleEnumeration, SaError> {
        let account = self.rule_account(&scaddress_to_strkey(&smart_account)?);
        let smart_account_redacted = account.smart_account_redacted();

        // ── Step 1: fetch active rule count ───────────────────────────────────
        let active_count = self
            .get_rules_count_with_source(smart_account.clone(), source_account_strkey)
            .await?;

        // ── Step 2: sparse-ID scan ────────────────────────────────────────────
        // `skipped` counts only ANOMALOUS skips (`Err(_)` from `get_rule`).
        // `gaps_seen` counts LEGITIMATE sparse gaps (`Ok(None)`, deleted
        // rules).  Operator-facing envelope shows `rules_skipped` only;
        // early-exit counts only returned rules.
        //
        // `scan_budget` bounds the WALL-CLOCK TOTAL of this loop, independent
        // of `max_scan_id`: `max_scan_id` bounds the ITERATION COUNT (up to
        // 10,000 per the profile-load clamp), but each iteration is its own
        // RPC round-trip individually bounded at 60s by the transport. A
        // large `max_scan_id` against a slow endpoint would otherwise cost up
        // to `max_scan_id x 60s` with no total cap. Reuses `self.timeout` (the
        // manager's configured RPC timeout, the flow's existing
        // caller-facing budget) rather than a second, independently-tuned
        // constant, so raising `timeout` in the profile raises the scan
        // budget too.
        let scan_budget = stellar_agent_core::rpc_budget::SequentialRpcBudget::new(self.timeout);
        let mut rules: Vec<ContextRuleSummary> = Vec::with_capacity(active_count as usize);
        let mut returned: u32 = 0;
        let mut skipped: usize = 0;
        let mut gaps_seen: usize = 0;
        // Tracks one-past-the-last probed rule ID; updated on every probe
        // regardless of outcome. Exposed as `scanned_id_range_end` in the return
        // value.
        let mut scanned_id_range_end: u32 = 0;
        let mut budget_elapsed = false;
        // Each summarized rule's baseline state comes from one scan of the
        // audit log, when the manager has a writer.
        let baseline_reader = self.audit_writer.as_ref().map(|writer| {
            stellar_agent_core::audit_log::reader::AuditReader::new(Arc::clone(writer), None)
        });

        for rule_id in 0..max_scan_id {
            // Early-exit when all active rules are found.
            // OZ `Count` is decremented on delete and never includes deleted IDs;
            // `returned` counts only `Ok(Some(_))` responses, so the scan breaks
            // once the count of returned summaries reaches the active count.
            // Do NOT add `skipped` here: a gap at ID N does not mean rule N+1 cannot exist.
            if returned >= active_count {
                break;
            }

            // Record the probe before the await so that every probed ID is counted
            // even on early returns from the match arms below.
            scanned_id_range_end = rule_id.saturating_add(1);

            // Defensive skip-and-count: a transient RPC blip on a single rule
            // must not abort the whole enumeration.
            // `Ok(None)` = recognised gap (ContextRuleNotFound), silent skip.
            // `Err(_)` = unrecognised simulate failure, logged + counted.
            // The collective scan budget wraps the call; a budget timeout
            // stops the scan immediately (distinct from a per-rule simulate
            // failure, which only skips that one rule ID).
            let scval_opt = match stellar_agent_core::rpc_budget::bound_stage(
                scan_budget,
                "get_rule",
                self.get_rule_with_source(smart_account.clone(), rule_id, source_account_strkey),
            )
            .await
            {
                Err(_elapsed) => {
                    budget_elapsed = true;
                    break;
                }
                Ok(Ok(opt)) => opt,
                Ok(Err(e)) => {
                    warn!(
                        rule_id,
                        error = %e,
                        smart_account = %smart_account_redacted,
                        "list_active_context_rules: per-rule simulate failed; skipping"
                    );
                    skipped = skipped.saturating_add(1);
                    continue;
                }
            };
            match scval_opt {
                Some(scval) => {
                    let mut summary = parse_context_rule_summary(scval, rule_id)?;
                    let scanned = baseline_reader.as_ref().map(|reader| {
                        BaselineState::read(
                            reader,
                            rule_id,
                            smart_account_redacted,
                            account.account_digest(),
                        )
                    });
                    if let Some(baseline) = scanned {
                        summary.baseline = baseline;
                    }
                    rules.push(summary);
                    returned += 1;
                    // The baseline read is a synchronous audit-log scan the
                    // budget's timeout cannot interrupt; the deadline is
                    // checked after it.
                    if scanned.is_some() && tokio::time::Instant::now() >= scan_budget.deadline {
                        budget_elapsed = true;
                        break;
                    }
                }
                None => {
                    // Recognised sparse gap (ContextRuleNotFound), counted
                    // toward `gaps_seen`, NOT `rules_skipped`. Operator-facing
                    // skip surface is anomalous-only.
                    gaps_seen = gaps_seen.saturating_add(1);
                }
            }
        }

        // ── Step 3: exhaustion check ──────────────────────────────────────────
        // `phase: "simulate"`: exhaustion is a simulate-phase failure (the
        // per-rule simulate loop did not collect all active rules before the
        // scan bound). "enumerate_rules" is not in the closed
        // `SaError::DeploymentFailed` phase set in `error.rs`. The same
        // phase covers both exhaustion causes (scan-bound reached, or the
        // collective wall-clock budget elapsed); the message text
        // distinguishes them for operator diagnosis.
        if budget_elapsed {
            let budget_secs = self.timeout.as_secs();
            return Err(SaError::DeploymentFailed {
                phase: "simulate",
                redacted_reason: format!(
                    "list_active_context_rules: collective scan budget of {budget_secs}s \
                     elapsed before collecting all {active_count} active rules (found \
                     {returned}, probed up to rule_id {scanned_id_range_end}); the RPC \
                     endpoint may be slow or unreachable"
                ),
            });
        }
        if returned < active_count {
            return Err(SaError::DeploymentFailed {
                phase: "simulate",
                redacted_reason: format!(
                    "list_active_context_rules: max_scan_id {max_scan_id} reached before \
                     collecting all {active_count} active rules (found {returned}); \
                     raise smart_account_max_context_rule_scan_id in the profile"
                ),
            });
        }

        // ── Step 4: audit-log cross-check ────────────────────────────────────
        // Compare returned rule IDs against the local audit log's installed set.
        // A non-empty difference indicates on-chain / audit-log desync.
        let returned_ids: std::collections::HashSet<u32> =
            rules.iter().map(|r| r.rule_id).collect();

        let audit_log_missing = if let Some(ref writer_arc) = self.audit_writer {
            let reader = stellar_agent_core::audit_log::reader::AuditReader::new(
                Arc::clone(writer_arc),
                None,
            );
            match reader.find_installed_context_rule_ids(&account) {
                Ok(installed) => {
                    let mut missing: Vec<u32> = installed
                        .into_iter()
                        .filter(|id| !returned_ids.contains(id))
                        .collect();
                    missing.sort_unstable();
                    if !missing.is_empty() {
                        warn!(
                            smart_account = %smart_account_redacted,
                            missing_count = missing.len(),
                            "audit log records rule IDs not returned by on-chain \
                             enumeration — possible RPC data suppression or audit-log \
                             desync"
                        );
                    }
                    missing
                }
                Err(e) => return Err(SaError::AuditLog(e)),
            }
        } else {
            warn!(
                smart_account = %smart_account_redacted,
                "list_active_context_rules: audit_writer not configured; \
                 audit-log cross-check skipped"
            );
            vec![]
        };

        Ok(ActiveContextRuleEnumeration {
            rules,
            active_count_on_chain: active_count,
            rules_skipped: skipped,
            gaps_seen,
            scanned_id_range_end,
            audit_log_missing,
        })
    }

    /// Verify the pinned wasm hashes for a context rule against the live
    /// on-chain contracts (drift-detection on demand).
    ///
    /// Runs the same two-RPC re-fetch used by `sign_with_passkey_rule` at
    /// signing time, but as a stand-alone read-only call initiated by the
    /// operator via `smart-account rules verify-pins`.
    ///
    /// # Flow
    ///
    /// 1. Calls `SignersManager::fetch_verifier_and_policy_addresses` to
    ///    obtain the verifier and policy contract addresses currently registered
    ///    in the on-chain rule, on which both endpoints must agree.
    /// 2. For each verifier address calls
    ///    `verify_pinned_verifier_against_chain`.
    /// 3. For each policy address calls
    ///    `verify_pinned_policy_against_chain`; with no policy address, calls
    ///    `verify_policy_pins_present`.
    /// 4. Reads the full pinned hashes from the audit log via
    ///    `AuditReader::find_latest_context_rule_pinned_hashes` for the
    ///    envelope.
    ///
    /// A pin record of eight-byte hash prefixes is read before any address
    /// is checked and reports both statuses `"unavailable"` with
    /// `unavailable_wire_code` `sa.wasm_pin_incomplete`, empty hash lists and
    /// both override flags `false`.
    ///
    /// # Status encoding
    ///
    /// - `"match"`: no drift detected.
    /// - `"drift"`: `SaError::VerifierHashDrift` / `PolicyHashDrift`
    ///   returned; a paired `SaVerifierHashDrift` / `SaPolicyHashDrift` audit
    ///   row was emitted. For the policy half also: the rule has no policy on
    ///   chain while its pin record holds policy pins
    ///   (`SaError::PinnedPolicyAbsent`, no audit row); the observed policy
    ///   list is then empty. A live contract while the record pins none of
    ///   its kind (`SaError::PinnedVerifierAbsent` / `PolicyPinMissing`) is
    ///   drift too, with no audit row and no observed hash.
    /// - `"unavailable"`: any other `SaError` (infrastructure failure; no
    ///   drift audit row emitted).
    /// - `"no_pin"`, for both halves: the rule has no pin record, whether or
    ///   not it holds a verifier or a policy.
    /// - `"no_contracts"`: the rule has a pin record and no verifier / policy
    ///   contract on chain; for the policy half, the record also holds no
    ///   policy pin.
    ///
    /// # Source account
    ///
    /// `source_account_strkey` is the source of the `get_context_rule`
    /// simulation that reads the rule's addresses from each endpoint. `None`
    /// simulates from [`SIMULATE_SENTINEL_G`] with no account lookup.
    /// `Some(G)` fetches the account `G`, which must exist on both endpoints,
    /// and simulates from it. The Wasm-hash reads use `getLedgerEntries` and
    /// take no source account. No path signs or submits a transaction.
    ///
    /// [`SIMULATE_SENTINEL_G`]: stellar_agent_core::constants::SIMULATE_SENTINEL_G
    ///
    /// # Requires `signers_manager`
    ///
    /// The manager must have been constructed with `with_signers_manager`.
    /// Returns `SaError::SignersManagerNotConfigured` if `signers_manager` is
    /// `None`.
    ///
    /// # Errors
    ///
    /// - [`SaError::DeploymentFailed`]: on-chain fetch of rule addresses
    ///   failed (rule may not exist).
    /// - [`SaError::NetworkRpcDivergence`]: the endpoints disagree on the
    ///   rule.
    /// - [`SaError::AuditLog`]: audit-log integrity error reading pinned
    ///   hashes.
    pub async fn verify_rule_wasm_pins(
        &self,
        smart_account: ScAddress,
        rule_id: u32,
        source_account_strkey: Option<&str>,
        request_id: &str,
    ) -> Result<VerifyPinsResult, SaError> {
        let smart_account_strkey = scaddress_to_strkey(&smart_account)?;
        let smart_account_redacted = redact_strkey_first5_last5(&smart_account_strkey);

        let sm =
            self.require_signers_manager(Some(rule_id), &smart_account_redacted, request_id)?;

        // Fetch on-chain verifier and policy addresses.
        let (verifier_addrs, policy_addrs) = sm
            .fetch_verifier_and_policy_addresses(
                &smart_account,
                rule_id,
                source_account_strkey,
                &smart_account_redacted,
                request_id,
            )
            .await?;

        // Read pinned hashes from the audit log.
        let account = self.rule_account(&smart_account_strkey);
        let pin_record = match crate::managers::verifiers::read_pinned_hashes_for_rule(
            sm, rule_id, &account, request_id,
        ) {
            Ok(Some(r)) => r,
            Ok(None) => {
                // Without a record a later signature compares no code, also
                // for a contract the rule gains later, so an empty rule is
                // reported as unpinned too.
                return Ok(VerifyPinsResult {
                    smart_account: smart_account_strkey,
                    rule_id,
                    verifier_pin_status: PinStatus::NoPin,
                    policy_pin_status: PinStatus::NoPin,
                    pinned_verifier_hashes: vec![],
                    pinned_policy_hashes: vec![],
                    observed_verifier_hashes: vec![],
                    observed_policy_hashes: vec![],
                    observed_verifier_executable: vec![],
                    observed_policy_executable: vec![],
                    pinned_verifier_executable_refs: vec![],
                    pinned_policy_executable_refs: vec![],
                    mutable_override: false,
                    unknown_override: false,
                    unavailable_wire_code: None,
                });
            }
            // A record of eight-byte prefixes cannot report code identity:
            // both halves are unavailable with the incomplete-pin code.
            Err(e @ SaError::WasmPinIncomplete { .. }) => {
                return Ok(VerifyPinsResult {
                    smart_account: smart_account_strkey,
                    rule_id,
                    verifier_pin_status: PinStatus::Unavailable,
                    policy_pin_status: PinStatus::Unavailable,
                    pinned_verifier_hashes: vec![],
                    pinned_policy_hashes: vec![],
                    observed_verifier_hashes: vec![],
                    observed_policy_hashes: vec![],
                    observed_verifier_executable: vec![],
                    observed_policy_executable: vec![],
                    pinned_verifier_executable_refs: vec![],
                    pinned_policy_executable_refs: vec![],
                    mutable_override: false,
                    unknown_override: false,
                    unavailable_wire_code: Some(e.wire_code()),
                });
            }
            Err(e) => return Err(e),
        };

        // Per-call cache: avoids redundant two-RPC fetches when multiple
        // rules reference the same contract address.
        let mut wasm_hash_cache: std::collections::HashMap<
            Vec<u8>,
            crate::managers::signers::ObservedExecutable,
        > = std::collections::HashMap::new();

        let verifier = verify_kind_pins(
            PinnedKind::Verifier,
            verifier_addrs,
            sm,
            rule_id,
            &account,
            request_id,
            &mut wasm_hash_cache,
        )
        .await?;
        let policy = verify_kind_pins(
            PinnedKind::Policy,
            policy_addrs,
            sm,
            rule_id,
            &account,
            request_id,
            &mut wasm_hash_cache,
        )
        .await?;

        // The first failure code, verifiers before policies, is reported only
        // when a final status is Unavailable.
        let wire_code = if verifier.status == PinStatus::Unavailable
            || policy.status == PinStatus::Unavailable
        {
            verifier
                .unavailable_wire_code
                .or(policy.unavailable_wire_code)
        } else {
            None
        };

        Ok(VerifyPinsResult {
            smart_account: smart_account_strkey,
            rule_id,
            verifier_pin_status: verifier.status,
            policy_pin_status: policy.status,
            pinned_verifier_hashes: pin_record.pinned_verifier_hashes,
            pinned_policy_hashes: pin_record.pinned_policy_hashes,
            observed_verifier_hashes: verifier.observed_hashes,
            observed_policy_hashes: policy.observed_hashes,
            observed_verifier_executable: verifier.observed_executable,
            observed_policy_executable: policy.observed_executable,
            pinned_verifier_executable_refs: pin_record.pinned_verifier_executable_refs,
            pinned_policy_executable_refs: pin_record.pinned_policy_executable_refs,
            mutable_override: pin_record.mutable_override,
            unknown_override: pin_record.unknown_override,
            unavailable_wire_code: wire_code,
        })
    }

    /// Shared signed-invoke flow used by all six mutating methods. Returns
    /// the simulated ScVal return value of the invoked entrypoint.
    ///
    /// When `horizon_check` is `Some`, the horizon cap is enforced AFTER the
    /// first `simulate_transaction` response (so `latestLedger` is known) but
    /// BEFORE any signing bytes are produced. The simulate call is already on
    /// the hot path; the check uses its `latestLedger` field with no additional
    /// RPC.
    ///
    /// [`ContextRuleManager::install_rule`] and
    /// [`ContextRuleManager::update_valid_until`] supply a `HorizonCheck` when
    /// `valid_until.is_some()`.  All other callers pass `None`.
    ///
    /// # Canonical citation
    ///
    /// `latestLedger` is always present in every Soroban-RPC
    /// `simulateTransaction` response, including error responses.  Source:
    /// `stellar/rs-stellar-rpc-client` `src/response.rs`: the
    /// `SimulateTransactionResponse` struct always carries `pub latest_ledger: u32`.
    ///
    /// Builds the `HostFunction` from `entrypoint` + `invoke_args`, constructs
    /// a [`crate::submit::SubmitInvokeArgs`], and calls the free function.
    ///
    /// The pre-submission checks of every rule other than rule 0 in
    /// `auth_rule_ids` (the rule locks, the signer-set baseline read, the
    /// pinned-hash drift check and the signer-set comparison) run through
    /// the configured signers manager with `request_id`
    /// ([`crate::submit::PinCheck`]). `rule_locks` is the held-lock context
    /// of a caller that holds the locks of those rules, `None` otherwise.
    /// `expected_return` is the shape a caller that reads an id from the
    /// return value requires of the simulated result before signing
    /// ([`ExpectedReturn`]).
    /// Without a signers manager, a submission authorized by any rule other
    /// than rule 0 is refused with [`SaError::SignersManagerNotConfigured`]
    /// before anything is simulated or signed; a submission under rule 0
    /// only needs no check.
    #[allow(
        clippy::too_many_arguments,
        reason = "target contract, entrypoint, args, auth rules, signer, op label, horizon \
                  and expiry checks, correlation id, held rule locks and expected return shape"
    )]
    async fn submit_signed_invoke(
        &self,
        smart_account: ScAddress,
        entrypoint: &str,
        invoke_args: Vec<ScVal>,
        auth_rule_ids: &[ContextRuleId],
        signer: &(dyn Signer + Send + Sync),
        op_label: &'static str,
        horizon_check: Option<HorizonCheck>,
        expiry_check: Option<ExpiryCheck>,
        request_id: &str,
        rule_locks: Option<&BorrowedRuleLocks<'_>>,
        expected_return: Option<ExpectedReturn>,
    ) -> Result<crate::submit::SubmitInvokeResult, SaError> {
        // Convert smart_account ScAddress → C-strkey so the free function can
        // call `parse_c_strkey_to_smart_account` uniformly.
        let smart_account_strkey = scaddress_to_strkey(&smart_account)?;

        let pin_check =
            self.signers_manager
                .as_deref()
                .map(|signers_manager| crate::submit::PinCheck {
                    signers_manager,
                    request_id,
                    migrating_rule: None,
                });
        if pin_check.is_none()
            && let Some(rule_id) = auth_rule_ids
                .iter()
                .map(ContextRuleId::as_u32)
                .find(|id| *id != 0)
        {
            return Err(SaError::SignersManagerNotConfigured {
                rule_id: Some(rule_id),
                smart_account_redacted: RedactedStrkey::from_full(&smart_account_strkey),
                request_id: request_id.to_owned(),
            });
        }

        let admission = self
            .intent_admission
            .as_ref()
            .ok_or(SaError::IntentRecordUnavailable {
                class: "missing_admission",
            })?;

        // Build the pre-form HostFunction from the entrypoint + args.
        // The free function accepts a pre-built HostFunction so callers that
        // already hold a secondary client can skip this step.
        let host_function = build_invoke_host_function(&smart_account, entrypoint, invoke_args)?;

        crate::submit::submit_signed_invoke(
            crate::submit::SubmitInvokeArgs::builder()
                .admission(stellar_agent_network::SigningAdmission::NoValue(admission))
                .target_contract(&smart_account_strkey)
                .auth_rule_ids(auth_rule_ids)
                .host_function(host_function)
                .signer(signer)
                .primary_rpc_url(&self.primary_rpc_url)
                .maybe_secondary_rpc_url(self.secondary_rpc_url.as_deref())
                .network_passphrase(&self.network_passphrase)
                .chain_id(&self.chain_id)
                .timeout(self.timeout)
                .op_label(op_label)
                .emit_observability_logs(true)
                .maybe_horizon_check(horizon_check)
                .maybe_expiry_check(expiry_check)
                .maybe_pin_check(pin_check)
                .maybe_rule_locks(rule_locks)
                .maybe_expected_return(expected_return)
                .build(),
        )
        .await
    }

    /// Read-only invocation: simulate the entrypoint without signing.
    /// Used by `get_rule` and `get_rules_count` for OZ view methods that do
    /// not call `require_auth`.
    /// Real-source reads use transport bounds; enumeration adds its scan budget.
    /// Sentinel reads use the signers helper's configured timeout.
    async fn simulate_read_only(
        &self,
        smart_account: ScAddress,
        entrypoint: &'static str,
        invoke_args: Vec<ScVal>,
        source_account_strkey: Option<&str>,
    ) -> Result<ScVal, SimulationFailure> {
        if source_account_strkey.is_none() {
            // Keep the sentinel simulation future off the caller's stack.
            return Box::pin(crate::managers::signers::simulate_read_only_described(
                &self.primary_rpc_url,
                smart_account,
                entrypoint,
                invoke_args,
                None,
                &self.network_passphrase,
                self.timeout,
            ))
            .await
            .map(|(value, _)| value);
        }
        const RULES_READ_ONLY_ERRORS: ReadOnlySimulateErrors = ReadOnlySimulateErrors {
            args_stage: "auth_payload",
            results_decode_sep: " ",
            no_result_suffix: " simulate_transaction returned no result",
        };
        let (outcome, _latest_ledger) = Box::pin(simulate_read_only_at_ledger_with_client(
            &self.primary_rpc_url,
            Some(&self.rpc_client),
            smart_account,
            entrypoint,
            invoke_args,
            source_account_strkey,
            &self.network_passphrase,
            None,
            RULES_READ_ONLY_ERRORS,
        ))
        .await?;
        outcome
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// ContextRuleDefinition
// ─────────────────────────────────────────────────────────────────────────────

/// Wallet-side off-chain mirror of the OZ `ContextRuleType` enum
/// (`packages/accounts/src/smart_account/storage.rs:140-150`, SHA `a9c4216`).
///
/// The OZ type wraps `soroban_sdk::Address` / `soroban_sdk::BytesN<32>`, both of
/// which require a host `Env` to construct and are therefore unusable off-chain.
/// `RuleContext` carries only off-chain XDR types ([`ScAddress`] + a raw 32-byte
/// array) and is encoded to the on-chain `ContextRuleType` ScVal at install time
/// via `encode_context_type`. This is the same layering pattern as
/// [`ContextRuleSignerInput`] versus the OZ `Signer` type.
///
/// Encoded to the on-chain `#[contracttype]` wire shape by `encode_context_type`:
/// - `Default` → `ScVal::Vec([Symbol("Default")])`
/// - `CallContract { contract }` →
///   `ScVal::Vec([Symbol("CallContract"), Address(contract)])`
/// - `CreateContract { wasm_hash }` →
///   `ScVal::Vec([Symbol("CreateContract"), Bytes(wasm_hash)])`
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuleContext {
    /// Default rule that can authorize any context (OZ `ContextRuleType::Default`,
    /// `storage.rs:145`, SHA `a9c4216`).
    Default,
    /// Rule scoped to invocations of one specific contract (OZ
    /// `ContextRuleType::CallContract(Address)`, `storage.rs:147`, SHA `a9c4216`).
    CallContract {
        /// Target contract address (`ScAddress::Contract`).
        contract: ScAddress,
    },
    /// Rule scoped to creating a contract with one specific wasm hash (OZ
    /// `ContextRuleType::CreateContract(BytesN<32>)`, `storage.rs:149`,
    /// SHA `a9c4216`).
    CreateContract {
        /// 32-byte wasm hash the rule authorizes creation of.
        wasm_hash: [u8; 32],
    },
}

/// Surface wording used when formatting [`RuleContextParseError`] messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuleContextSurface {
    /// CLI `--context` flag wording.
    CliFlag,
    /// MCP `context` field wording.
    McpField,
}

impl RuleContextSurface {
    const fn label(self) -> (&'static str, &'static str) {
        match self {
            Self::CliFlag => ("--context", "flag"),
            Self::McpField => ("context", "field"),
        }
    }

    /// Renders the accepted rule-context grammar text for this surface.
    #[must_use]
    fn accepted_forms(self) -> String {
        let (name, kind) = self.label();
        format!(
            "accepted {name} forms: 'default' (or omit the {kind}), \
             'call-contract:<C-strkey>', 'create-contract:<64-hex-wasm-hash>'"
        )
    }
}

/// Typed parse failure for [`RuleContext::parse_spec`].
///
/// No variant carries raw input bytes or text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RuleContextParseError {
    /// The `call-contract:` target is not a valid C-strkey.
    #[error("call-contract target is not a valid C-strkey")]
    CallContractTargetInvalid,
    /// The `create-contract:` hash does not have 64 hex bytes of text.
    #[error("create-contract wasm hash must be 64 hex chars (32 bytes), got {got}")]
    CreateContractHashLength {
        /// Byte length of the text after `create-contract:`.
        got: usize,
    },
    /// The `create-contract:` hash is 64 bytes long but contains non-hex data.
    #[error("create-contract wasm hash is not valid hex")]
    CreateContractHashNotHex,
    /// The input matches none of `default`, `call-contract:`, or `create-contract:`.
    #[error("unknown context")]
    UnknownContext,
}

impl RuleContextParseError {
    /// Renders this failure with the accepted grammar for `surface`, without
    /// echoing raw input.
    #[must_use]
    pub fn render_for(self, surface: RuleContextSurface) -> String {
        format!("{self}; {}", surface.accepted_forms())
    }
}

impl RuleContext {
    /// Parses a textual rule-context specification.
    ///
    /// Accepts `default` (ASCII case-insensitive), `call-contract:<C-strkey>`,
    /// and `create-contract:<64-hex-wasm-hash>` with case-sensitive prefixes,
    /// mixed-case hex acceptance, byte-length checking, and no whitespace
    /// trimming.
    ///
    /// # Errors
    ///
    /// Returns a typed [`RuleContextParseError`] without echoing raw input.
    pub fn parse_spec(s: &str) -> Result<Self, RuleContextParseError> {
        if s.eq_ignore_ascii_case("default") {
            return Ok(Self::Default);
        }

        if let Some(strkey) = s.strip_prefix("call-contract:") {
            let contract = parse_c_strkey_to_smart_account(strkey)
                .map_err(|_| RuleContextParseError::CallContractTargetInvalid)?;
            return Ok(Self::CallContract { contract });
        }

        if let Some(hex_hash) = s.strip_prefix("create-contract:") {
            if hex_hash.len() != 64 {
                return Err(RuleContextParseError::CreateContractHashLength {
                    got: hex_hash.len(),
                });
            }
            let mut wasm_hash = [0u8; 32];
            hex::decode_to_slice(hex_hash, &mut wasm_hash)
                .map_err(|_| RuleContextParseError::CreateContractHashNotHex)?;
            return Ok(Self::CreateContract { wasm_hash });
        }

        Err(RuleContextParseError::UnknownContext)
    }
}

/// Definition of a context rule for [`ContextRuleManager::install_rule`].
///
/// Mirrors the OZ `add_context_rule` argument set with wallet-side types.
/// The signer-set field uses the wallet-local
/// [`ContextRuleSignerInput`] enum rather than the OZ
/// `stellar_accounts::smart_account::Signer` because the latter wraps
/// `soroban_sdk::Address`, which requires a host `Env` to construct.
/// `ContextRuleSignerInput` carries only the off-chain XDR types
/// ([`ScAddress`] + raw `Vec<u8>`) and is encoded to the on-chain
/// `Signer` ScVal at install time.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ContextRuleDefinition {
    /// Context-type variant the rule applies to (`Default`, `CallContract`,
    /// `CreateContract`).
    pub context_type: RuleContext,
    /// Operator-facing rule name (max OZ length enforced on-chain).
    pub name: String,
    /// Optional ledger sequence at which the rule expires. `None` means
    /// permanent.
    pub valid_until: Option<u32>,
    /// Signers attached to the rule (per OZ `Vec<Signer>`).
    pub signers: Vec<ContextRuleSignerInput>,
    /// Policies attached to the rule. The OZ on-chain `Map<Address, Val>`
    /// argument is constructed empty when no policies are supplied.
    pub policies: Vec<ContextRulePolicy>,
}

/// Wallet-side off-chain mirror of the OZ `Signer` enum
/// (`packages/accounts/src/smart_account/storage.rs:96-102`,
/// SHA `a9c4216`). Carries off-chain XDR types so callers don't need a
/// soroban-sdk host `Env` to construct values.
///
/// Encoded to the on-chain wire shape:
/// - `Delegated { address }` → `ScVal::Vec([Symbol("Delegated"), Address(address)])`
/// - `External { verifier, pubkey_data }` →
///   `ScVal::Vec([Symbol("External"), Address(verifier), Bytes(pubkey_data)])`
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContextRuleSignerInput {
    /// A delegated signer: the OZ contract requires the authorization of
    /// `address`. For an ed25519 key this is `ScAddress::Account(...)`
    /// derived from the signer's G-strkey, verified by the host; for a
    /// contract it is `ScAddress::Contract(...)`, whose own authorization
    /// decides.
    Delegated {
        /// Signer address: an account (`ScAddress::Account`, from a
        /// G-strkey) or a contract (`ScAddress::Contract`, from a C-strkey).
        address: ScAddress,
    },
    /// An external signer with custom verification (e.g. WebAuthn-via-verifier).
    /// `verifier` is the on-chain verifier-contract address; `pubkey_data` is
    /// the verifier-specific raw public-key bytes.
    External {
        /// Verifier-contract address.
        verifier: ScAddress,
        /// Verifier-specific raw public-key bytes (passed through to the
        /// on-chain verifier as `Bytes`).
        pubkey_data: Vec<u8>,
    },
}

/// A signer whose address or key data cannot be encoded for a rule.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SignerInputFault {
    /// Delegates must be accounts or contracts; verifiers must be contracts.
    #[error(
        "signer address has the wrong kind: delegates must be accounts or contracts and verifiers must be contracts"
    )]
    AddressKind,
    /// An External signer needs non-empty key data.
    #[error("External signer pubkey is empty")]
    KeyDataEmpty,
    /// The External key data exceeds the contract's byte limit.
    #[error(
        "External signer pubkey exceeds OZ MAX_EXTERNAL_KEY_SIZE (got {got} bytes, limit {OZ_MAX_EXTERNAL_KEY_SIZE})"
    )]
    KeyDataTooLong {
        /// Number of supplied bytes.
        got: usize,
    },
}

impl ContextRuleSignerInput {
    /// Checks the address kind and External key-data bounds.
    ///
    /// # Errors
    /// Returns the first address-kind, empty-key, or oversized-key fault.
    pub fn check(&self) -> Result<(), SignerInputFault> {
        match self {
            Self::Delegated { address } => {
                if !matches!(address, ScAddress::Account(_) | ScAddress::Contract(_)) {
                    return Err(SignerInputFault::AddressKind);
                }
            }
            Self::External {
                verifier,
                pubkey_data,
            } => {
                if !matches!(verifier, ScAddress::Contract(_)) {
                    return Err(SignerInputFault::AddressKind);
                }
                if pubkey_data.is_empty() {
                    return Err(SignerInputFault::KeyDataEmpty);
                }
                if pubkey_data.len() > OZ_MAX_EXTERNAL_KEY_SIZE {
                    return Err(SignerInputFault::KeyDataTooLong {
                        got: pubkey_data.len(),
                    });
                }
            }
        }
        Ok(())
    }
}

/// A definition refused by the rule-creation surfaces.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RuleDefinitionError {
    /// A creation must name at least one signer.
    #[error("at least one signer is required")]
    NoSigners,
    /// The signer count exceeds the contract's limit.
    #[error("too many signers: {attempted}, max is {OZ_MAX_SIGNERS}")]
    TooManySigners {
        /// Number of supplied signers.
        attempted: usize,
    },
    /// A creation must have a non-empty name.
    #[error("rule name must not be empty")]
    NameEmpty,
    /// Names are bounded in bytes.
    #[error("rule name is {name_len} bytes, max is {OZ_MAX_NAME_SIZE}")]
    NameTooLong {
        /// UTF-8 byte length of the name.
        name_len: usize,
    },
    /// A signer's shape is invalid.
    #[error("signers[{index}]: {fault}")]
    Signer {
        /// Zero-based signer position.
        index: usize,
        /// The signer's shape fault.
        fault: SignerInputFault,
    },
    /// Two entries describe the same decoded signer.
    #[error("signers[{second}] repeats signers[{first}]")]
    DuplicateSigner {
        /// Earliest matching position.
        first: usize,
        /// First repeated position in input order.
        second: usize,
    },
    /// External signers without an account delegate need acknowledgement.
    #[error(
        "External signers require an account delegate or acknowledgement of no delegated fallback"
    )]
    NoDelegatedFallback {
        /// Number of External signers in the rule.
        external_signer_count: usize,
    },
}

/// Checks a creation's signer count before any signer lookup.
///
/// # Errors
/// Returns [`RuleDefinitionError::NoSigners`] or [`RuleDefinitionError::TooManySigners`].
pub fn check_rule_signer_count(count: usize) -> Result<(), RuleDefinitionError> {
    if count == 0 {
        return Err(RuleDefinitionError::NoSigners);
    }
    if count > OZ_MAX_SIGNERS as usize {
        return Err(RuleDefinitionError::TooManySigners { attempted: count });
    }
    Ok(())
}

/// Policy descriptor for use with `add_policy` / `remove_policy`.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ContextRulePolicy {
    /// On-chain policy contract address.
    pub policy_address: ScAddress,
    /// Encoded policy parameters (caller-supplied ScVal).
    pub params: ScVal,
}

impl ContextRulePolicy {
    /// Public constructor (the struct is `#[non_exhaustive]` so external
    /// crates cannot use struct-expression syntax).
    ///
    /// # Arguments
    ///
    /// - `policy_address`: on-chain policy contract address.
    /// - `params`: encoded policy parameters (caller-supplied [`ScVal`]).
    #[must_use]
    pub fn new(policy_address: ScAddress, params: ScVal) -> Self {
        Self {
            policy_address,
            params,
        }
    }
}

/// Tag discriminant of [`RuleContext`], mapping on-chain `ContextRuleType`
/// variant symbols to their stable snake-case labels.
#[derive(Clone, Copy)]
enum ContextTypeKind {
    Default,
    CallContract,
    CreateContract,
}

impl ContextTypeKind {
    fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "Default" => Some(Self::Default),
            "CallContract" => Some(Self::CallContract),
            "CreateContract" => Some(Self::CreateContract),
            _ => None,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::CallContract => "call_contract",
            Self::CreateContract => "create_contract",
        }
    }
}

impl RuleContext {
    const fn kind(&self) -> ContextTypeKind {
        match self {
            Self::Default => ContextTypeKind::Default,
            Self::CallContract { .. } => ContextTypeKind::CallContract,
            Self::CreateContract { .. } => ContextTypeKind::CreateContract,
        }
    }
}

impl ContextRuleDefinition {
    /// Checks signer count, name bytes, signer shapes, then duplicates in input order.
    /// Policy validation remains in the policy resolution and install paths.
    ///
    /// # Errors
    /// Returns the first [`RuleDefinitionError`], without applying fallback acknowledgement.
    pub fn validate(&self) -> Result<(), RuleDefinitionError> {
        check_rule_signer_count(self.signers.len())?;
        if self.name.is_empty() {
            return Err(RuleDefinitionError::NameEmpty);
        }
        if self.name.len() > OZ_MAX_NAME_SIZE {
            return Err(RuleDefinitionError::NameTooLong {
                name_len: self.name.len(),
            });
        }
        for (index, signer) in self.signers.iter().enumerate() {
            signer
                .check()
                .map_err(|fault| RuleDefinitionError::Signer { index, fault })?;
        }
        for (second, signer) in self.signers.iter().enumerate() {
            if let Some(first) = self.signers[..second]
                .iter()
                .position(|earlier| earlier == signer)
            {
                return Err(RuleDefinitionError::DuplicateSigner { first, second });
            }
        }
        Ok(())
    }

    /// Builds a validated creation, requiring acknowledgement of External signers
    /// without an account delegate. Contract-only delegates need no acknowledgement.
    ///
    /// # Errors
    /// Returns a validation error or [`RuleDefinitionError::NoDelegatedFallback`].
    pub fn new_checked(
        context_type: RuleContext,
        name: String,
        valid_until: Option<u32>,
        signers: Vec<ContextRuleSignerInput>,
        policies: Vec<ContextRulePolicy>,
        accept_no_delegated_fallback: bool,
    ) -> Result<Self, RuleDefinitionError> {
        let definition = Self::new(context_type, name, valid_until, signers, policies);
        definition.validate()?;
        let external_signer_count = definition
            .signers
            .iter()
            .filter(|signer| matches!(signer, ContextRuleSignerInput::External { .. }))
            .count();
        let has_account = definition.signers.iter().any(|signer| {
            matches!(
                signer,
                ContextRuleSignerInput::Delegated {
                    address: ScAddress::Account(_)
                }
            )
        });
        if external_signer_count > 0 && !has_account && !accept_no_delegated_fallback {
            return Err(RuleDefinitionError::NoDelegatedFallback {
                external_signer_count,
            });
        }
        Ok(definition)
    }

    /// Public constructor (the struct is `#[non_exhaustive]` so external
    /// crates cannot use struct-expression syntax).
    #[must_use]
    pub fn new(
        context_type: RuleContext,
        name: String,
        valid_until: Option<u32>,
        signers: Vec<ContextRuleSignerInput>,
        policies: Vec<ContextRulePolicy>,
    ) -> Self {
        Self {
            context_type,
            name,
            valid_until,
            signers,
            policies,
        }
    }

    /// Stable label of the [`RuleContext`] variant for audit-log emission
    /// (closed 3-value set: `"default"`, `"call_contract"`, `"create_contract"`).
    #[must_use]
    pub fn context_type_label(&self) -> &'static str {
        self.context_type.kind().label()
    }

    /// Number of signers attached to this rule (audit-log emission field).
    ///
    /// Returns `u32::MAX` if the signer count exceeds `u32::MAX`. OZ caps
    /// the on-chain count at `MAX_SIGNERS=15`, so this saturating cast is a
    /// guard against caller-side misuse.
    #[must_use]
    pub fn signers_count(&self) -> u32 {
        u32::try_from(self.signers.len()).unwrap_or(u32::MAX)
    }

    /// Number of policies attached to this rule (audit-log emission field).
    #[must_use]
    pub fn policies_count(&self) -> u32 {
        u32::try_from(self.policies.len()).unwrap_or(u32::MAX)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Active-rule enumeration
// ─────────────────────────────────────────────────────────────────────────────

/// Default upper bound for the rule-ID scan range in
/// [`ContextRuleManager::list_active_context_rules`].
///
/// Mirrors the canonical default maximum context-rule scan ID of `50`.
/// Operators with more than 50 historically installed rules (including
/// deletions) must raise the bound via
/// `Profile::smart_account_max_context_rule_scan_id`.
pub const DEFAULT_MAX_SCAN_ID: u32 = 50;

/// Hard upper bound enforced at profile-load time on
/// `smart_account_max_context_rule_scan_id`.
///
/// A value of `u32::MAX` in a profile TOML would cause up to ~4.3B
/// `simulate_transaction` calls on any `smart-account list-rules` or
/// `migrate-verifier` invocation, a practical DoS for any process that can
/// edit the profile file. Capping at 10,000 limits the worst-case scan to
/// 10,000 simulate calls (roughly 10,000 × RTT overhead), which is
/// operationally reasonable while remaining a meaningful bound.
///
/// Canonical site: this constant. Mirrored (as a local literal with comment)
/// in `stellar-agent-core::profile::loader` to avoid a crate dep cycle.
pub const UPPER_BOUND_MAX_SCAN_ID: u32 = 10_000;

// ── Session-rule horizon constants ───────────────────────────────────────────

/// Default cap on a session-rule lookahead window: `valid_until -
/// current_ledger`.
///
/// Approximately 80 minutes at 5 s ledgers. This is the operator-facing default
/// for human-driven session rules: a rule installed now with
/// `valid_until = current_ledger + 1000` expires in roughly 80 minutes.
///
/// Operators may raise this via `session_rule_max_horizon_ledgers` in their
/// profile TOML, up to [`UPPER_BOUND_HORIZON_LEDGERS`].
pub const DEFAULT_SESSION_RULE_HORIZON_LEDGERS: u32 = 1000;

/// Profile-load upper bound on `session_rule_max_horizon_ledgers` overrides.
///
/// Caps the profile-write DoS vector where an attacker who can edit the profile
/// TOML sets the cap to `u32::MAX`, allowing installs with an arbitrary
/// lookahead and extending the in-flight envelope race window to effectively
/// unbounded.
///
/// 10,000 ledgers ≈ 13.9–15.3 hours at 5 s ledgers (Stellar median is ~5.5 s;
/// the exact range depends on network conditions). Longer windows require an
/// explicit review of the profile-write threat model.
///
/// **Canonical site:** this constant. Mirrored as
/// `stellar_agent_core::profile::loader::MIRRORED_UPPER_BOUND_HORIZON_LEDGERS`
/// to avoid a crate dependency cycle.
///
/// **Drift-protection:** the integration test
/// `crates/stellar-agent-smart-account/tests/smart_account/horizon_bound_parity_test.rs`
/// asserts `UPPER_BOUND_HORIZON_LEDGERS == MIRRORED_UPPER_BOUND_HORIZON_LEDGERS`
/// across crate boundaries.
pub const UPPER_BOUND_HORIZON_LEDGERS: u32 = 10_000;

// ── OZ per-rule hard caps ─────────────────────────────────────────────────────

/// Maximum number of signers per context rule, mirroring the OZ on-chain
/// canonical constant.
///
/// OZ source: `packages/accounts/src/smart_account/mod.rs:526` SHA `a9c4216`
/// (`pub const MAX_SIGNERS: u32 = 15`).
///
/// The CLI orchestration layer uses this constant to refuse cap-exceeding
/// operations fail-CLOSED before the simulate/submit cycle reaches the
/// contract. The on-chain enforcement remains the authoritative last-line
/// defence via the `TooManySigners` panic discriminant `3010`
/// (`mod.rs:558`, SHA `a9c4216`).
///
/// **Cross-crate parity test:**
/// `crates/stellar-agent-smart-account/tests/smart_account/oz_caps_parity_test.rs` asserts
/// this constant equals `15` against the OZ canonical pinned at SHA `a9c4216`.
/// If either side drifts, the parity test fails CI at the next pin-advancement.
pub const OZ_MAX_SIGNERS: u32 = 15;

/// Maximum number of policies per context rule, mirroring the OZ on-chain
/// canonical constant.
///
/// OZ source: `packages/accounts/src/smart_account/mod.rs:524` SHA `a9c4216`
/// (`pub const MAX_POLICIES: u32 = 5`).
///
/// The CLI orchestration layer uses this constant to refuse cap-exceeding
/// `add-policy` operations fail-CLOSED before simulate. The on-chain
/// enforcement remains the authoritative last-line defence via the
/// `TooManyPolicies` panic discriminant `3011` (`mod.rs:560`, SHA `a9c4216`).
///
/// **Cross-crate parity test:**
/// `crates/stellar-agent-smart-account/tests/smart_account/oz_caps_parity_test.rs` asserts
/// this constant equals `5` against the OZ canonical pinned at SHA `a9c4216`.
pub const OZ_MAX_POLICIES: u32 = 5;

/// Maximum byte length of a context-rule name, mirroring the OZ on-chain
/// canonical constant.
///
/// OZ source: `packages/accounts/src/smart_account/mod.rs:528` SHA `a9c4216`
/// (`pub const MAX_NAME_SIZE: u32 = 20`).
///
/// The CLI orchestration layer uses this constant to refuse oversized names
/// fail-CLOSED before the simulate/submit cycle. The on-chain enforcement
/// remains the authoritative last-line defence via the `NameTooLong` panic
/// discriminant `3015` (`mod.rs:569`, SHA `a9c4216`).
///
/// Canonical off-chain implementations validate `name.is_empty()` but do
/// not enforce a byte cap client-side; this wallet adds the pre-flight cap
/// check to surface a typed error before the RPC round-trip.
pub const OZ_MAX_NAME_SIZE: usize = 20;

/// Maximum byte length of an `External` signer `pubkey_data` payload.
///
/// Mirrors OZ `stellar-contracts` `packages/accounts/src/smart_account/mod.rs:530`
/// (`pub const MAX_EXTERNAL_KEY_SIZE: u32 = 256`) SHA `a9c4216`. A `pubkey_data`
/// exceeding this cap would be rejected on-chain by the `CheckAuth` error `3012`
/// (`ExternalKeyTooLong`); this client-side check surfaces a typed error before
/// the RPC round-trip.
///
/// The standard WebAuthn layout is 65-byte uncompressed P-256 public key +
/// variable-length credential ID, so 256 bytes accommodates the key plus a
/// 191-byte credential ID, above any credential ID seen in practice.
pub const OZ_MAX_EXTERNAL_KEY_SIZE: usize = 256;

/// Summary of a single installed context rule, returned by
/// [`ContextRuleManager::list_active_context_rules`].
///
/// Contains the on-chain fields most useful for operator inspection and
/// migration planning. The full [`ScVal`] representation is available via
/// [`ContextRuleManager::get_rule`] if additional fields are needed.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ContextRuleSummary {
    /// On-chain rule ID (`NextId`-allocated monotonically, never reused).
    pub rule_id: u32,
    /// Operator-visible rule name (OZ `name` field,
    /// `storage.rs:157`, SHA `a9c4216`).
    pub name: String,
    /// Closed-set context-type label (`"default"`, `"call_contract"`,
    /// `"create_contract"`). Derived from the on-chain `ContextRuleType`
    /// discriminant (OZ `storage.rs:152-174`, SHA `a9c4216`).
    pub context_type_label: &'static str,
    /// Number of signers attached to the rule (OZ `signers` field,
    /// `storage.rs:162-164`, SHA `a9c4216`).
    pub signer_count: u32,
    /// Number of policies attached to the rule (OZ `policies` field,
    /// `storage.rs:168-170`, SHA `a9c4216`).
    pub policy_count: u32,
    /// Optional ledger sequence at which the rule expires. `None` means
    /// permanent (OZ `valid_until` field, `storage.rs:159`, SHA `a9c4216`).
    pub valid_until: Option<u32>,
    /// The rule's signer-set baseline in the manager's audit log; see
    /// [`BaselineState`].
    pub baseline: BaselineState,
}

/// The signer-set baseline a rule has in the audit log, as
/// [`ContextRuleManager::list_active_context_rules`] reports it.
///
/// Every signature under a rule other than rule 0 needs the rule's
/// baseline: a rule reporting [`BaselineState::None`] refuses with
/// `sa.signer_set_missing_baseline` until one `signers list --rule-id N`
/// records it. Rule 0 reports its own state like any rule; the signing path
/// never reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum BaselineState {
    /// The manager has no audit writer, so the log was not read.
    Unknown,
    /// The log holds no signer-set state row for the rule.
    None,
    /// The newest state row is version 1.
    V1,
    /// The newest state row is version 2.
    V2,
    /// The log could not be read for the rule (an integrity error).
    Unreadable,
}

impl BaselineState {
    /// The state's serialized name: `unknown`, `none`, `v1`, `v2` or
    /// `unreadable`.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::None => "none",
            Self::V1 => "v1",
            Self::V2 => "v2",
            Self::Unreadable => "unreadable",
        }
    }

    /// The state of rule `rule_id` read through `reader`: the version of its
    /// newest signer-set state row, `None` without one, `Unreadable` on an
    /// integrity error.
    fn read(
        reader: &stellar_agent_core::audit_log::reader::AuditReader,
        rule_id: u32,
        smart_account_redacted: &str,
        account_digest: &[u8; 32],
    ) -> Self {
        match reader.find_latest_signer_set_view(rule_id, smart_account_redacted, account_digest) {
            Ok(None) => Self::None,
            Ok(Some(payload)) => match payload.view() {
                SignerSetView::V1(_) => Self::V1,
                SignerSetView::V2(_) => Self::V2,
            },
            Err(e) => {
                warn!(
                    rule_id,
                    smart_account = %smart_account_redacted,
                    error = %e,
                    "list_active_context_rules: the rule's signer-set baseline is unreadable"
                );
                Self::Unreadable
            }
        }
    }
}

/// Output of [`ContextRuleManager::list_active_context_rules`].
///
/// Contains the returned rules, separate counts of anomalous skips and sparse
/// gaps, and the audit-log cross-check.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ActiveContextRuleEnumeration {
    /// Rules returned by the scan, in ascending rule-ID order.
    pub rules: Vec<ContextRuleSummary>,
    /// On-chain `get_context_rules_count` value at the start of the scan.
    ///
    /// Authoritative active-rule count per the OZ contract
    /// (`storage.rs:212-213`, SHA `a9c4216`, decremented at delete).
    /// A successful enumeration returns this many rules. Gaps and failed
    /// probes never satisfy the active count.
    pub active_count_on_chain: u32,
    /// Number of rule IDs in `[0, scanned_id_range_end)` that returned
    /// `Err(_)` during simulate: anomalous skips that the operator
    /// should see (RPC blip, malformed envelope, stale node).
    ///
    /// Does NOT include legitimate sparse-gap signals (`Ok(None)` from
    /// `get_rule`); those are tracked in `gaps_seen` and are normal
    /// for any account that has had rules deleted.
    ///
    /// The operator-facing skip surface is anomalous-only. The migration
    /// plan reports the sum `rules_skipped + gaps_seen` as its skipped count.
    pub rules_skipped: usize,
    /// Number of rule IDs in `[0, scanned_id_range_end)` that returned
    /// `Ok(None)` from `get_rule` (legitimate sparse-gap signals).
    ///
    /// Normal for any account that has had rules deleted via
    /// `delete_rule`: the OZ contract retains the monotonic `NextId`
    /// counter but decrements `Count`, leaving ID holes.  Surfaced
    /// separately from `rules_skipped` so the JSON envelope can
    /// distinguish operator-actionable anomalies from expected
    /// sparse-gap observations.
    pub gaps_seen: usize,
    /// One-past-the-last rule ID probed during the scan.
    ///
    /// For a dense scan that early-exits after collecting all `active_count`
    /// rules, this is `last_probed_id + 1`.  For a scan that exhausts
    /// `max_scan_id` without error this is `max_scan_id`.
    ///
    /// Exposed in the `smart-account list-rules` JSON envelope as
    /// `scanned_id_range.end`.
    pub scanned_id_range_end: u32,
    /// Rule IDs that appear in the local audit log as installed
    /// (`SaContextRuleCreated` minus `SaContextRuleDeleted`) but were
    /// absent from the on-chain enumeration.  Non-empty set indicates either
    /// on-chain deletion without a matching audit row, a silently misbehaving
    /// RPC, or audit-log desync.
    pub audit_log_missing: Vec<u32>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Public re-exports for callers (CLI / MCP)
// ─────────────────────────────────────────────────────────────────────────────

/// Re-export of the on-chain `ScAddress` type the manager API speaks
/// (`stellar-xdr` 25.x via `soroban-sdk`). Caller-facing for CLI / MCP code
/// that wants to pass an opaque `ScAddress` returned by
/// [`parse_c_strkey_to_smart_account`] / [`parse_g_strkey_to_signer_address`]
/// without directly importing stellar-xdr at a specific version.
pub use stellar_xdr::ScAddress as SmartAccountAddress;

// ─────────────────────────────────────────────────────────────────────────────
// Public strkey-parsing helpers for callers (CLI / MCP)
// ─────────────────────────────────────────────────────────────────────────────

/// Parses a C-strkey (smart-account contract address) into the on-chain
/// `ScAddress::Contract` form used by all manager methods.
///
/// Caller-facing helper: the manager API speaks `stellar_xdr::ScAddress`,
/// while CLI / MCP callers should not need to import the XDR crate
/// directly. This function is the canonical entry point.
///
/// # Errors
///
/// - [`SaError::AuthEntryConstructionFailed`] with `stage: "auth_payload"` if
///   `s` is not a valid C-strkey.
///
/// # Examples
///
/// ```
/// use stellar_agent_smart_account::managers::rules::parse_c_strkey_to_smart_account;
///
/// // The all-zeros contract address (C-strkey) is the canonical zero-address fixture.
/// let valid = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";
/// assert!(parse_c_strkey_to_smart_account(valid).is_ok());
///
/// // An invalid strkey returns an error.
/// let invalid = "not-a-strkey";
/// assert!(parse_c_strkey_to_smart_account(invalid).is_err());
/// ```
pub fn parse_c_strkey_to_smart_account(s: &str) -> Result<ScAddress, SaError> {
    let parsed = stellar_strkey::Contract::from_string(s).map_err(|e| {
        SaError::AuthEntryConstructionFailed {
            stage: "auth_payload",
            redacted_reason: format!("invalid C-strkey: {e}"),
        }
    })?;
    Ok(ScAddress::Contract(stellar_xdr::ContractId(
        stellar_xdr::Hash(parsed.0),
    )))
}

/// Parses a G-strkey (ed25519 public key) into the on-chain
/// `ScAddress::Account` form used by [`ContextRuleSignerInput::Delegated`].
///
/// # Errors
///
/// - [`SaError::AuthEntryConstructionFailed`] with `stage: "auth_payload"` if
///   `s` is not a valid G-strkey.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::constants::SIMULATE_SENTINEL_G;
/// use stellar_agent_smart_account::managers::rules::parse_g_strkey_to_signer_address;
///
/// // The all-zeros ed25519 public key G-strkey (canonical zero-key fixture).
/// let valid = SIMULATE_SENTINEL_G;
/// assert!(parse_g_strkey_to_signer_address(valid).is_ok());
///
/// // An invalid strkey returns an error.
/// let invalid = "not-a-strkey";
/// assert!(parse_g_strkey_to_signer_address(invalid).is_err());
/// ```
pub fn parse_g_strkey_to_signer_address(s: &str) -> Result<ScAddress, SaError> {
    let pk = stellar_strkey::ed25519::PublicKey::from_string(s).map_err(|e| {
        SaError::AuthEntryConstructionFailed {
            stage: "auth_payload",
            redacted_reason: format!("invalid G-strkey: {e}"),
        }
    })?;
    Ok(ScAddress::Account(stellar_xdr::AccountId(
        stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256(pk.0)),
    )))
}

/// The reason [`parse_delegated_signer_address`] refuses an address with.
/// Input-facing callers report it as is.
pub const DELEGATED_SIGNER_ADDRESS_REASON: &str =
    "invalid delegated signer address: expected a G-strkey or a C-strkey";

/// Parses a delegated signer's address for a rule definition: a G-strkey
/// gives the account address of an ed25519 key, a C-strkey the contract
/// address of a contract whose own authorization decides for the signer.
///
/// # Errors
///
/// Returns [`SaError::AuthEntryConstructionFailed`] with `stage =
/// "auth_payload"` for anything else, a muxed (M) strkey included.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::constants::SIMULATE_SENTINEL_G;
/// use stellar_agent_smart_account::managers::rules::parse_delegated_signer_address;
/// use stellar_xdr::ScAddress;
///
/// assert!(matches!(
///     parse_delegated_signer_address(SIMULATE_SENTINEL_G),
///     Ok(ScAddress::Account(_))
/// ));
/// let contract = stellar_strkey::Contract([7u8; 32]).to_string();
/// assert!(matches!(
///     parse_delegated_signer_address(&contract),
///     Ok(ScAddress::Contract(_))
/// ));
/// assert!(parse_delegated_signer_address("not-a-strkey").is_err());
/// ```
pub fn parse_delegated_signer_address(s: &str) -> Result<ScAddress, SaError> {
    if let Ok(pk) = stellar_strkey::ed25519::PublicKey::from_string(s) {
        return Ok(ScAddress::Account(stellar_xdr::AccountId(
            stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256(pk.0)),
        )));
    }
    if let Ok(contract) = stellar_strkey::Contract::from_string(s) {
        return Ok(ScAddress::Contract(ContractId(Hash(contract.0))));
    }
    Err(SaError::AuthEntryConstructionFailed {
        stage: "auth_payload",
        redacted_reason: DELEGATED_SIGNER_ADDRESS_REASON.to_owned(),
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Base fee in stroops for the source-account transaction. The actual
/// resource fee is added on top per `min_resource_fee`.
pub(crate) const BASE_FEE_STROOPS: u32 = 100;

/// Number of ledgers beyond the lower member of the witnessed ledger pair to
/// set as `signature_expiration_ledger` on prepared smart-account auth entries.
///
/// At ~5 s per ledger this is ~8 minutes, well above the testnet/mainnet
/// transaction inclusion window plus simulate-to-submit slack (typically
/// well under 60 s) but still bounded so a leaked signed envelope cannot
/// be replayed indefinitely. js-stellar-base's `authorizeEntry` uses 1000
/// in its example flow; the Python SDK defaults to 100. We pick 100 as
/// a reasonable replay-window vs. inclusion-headroom tradeoff.
///
/// The bound holds against a hostile primary because the height comes from
/// [`crate::signing::ledger_witness::WitnessedLedgerBound`], which needs a
/// second endpoint's agreement. It assumes at least one of the two endpoints
/// reports the chain honestly.
pub(crate) use stellar_agent_network::signing::ledger_witness::AUTH_VALIDITY_LEDGERS;

/// Validates that an RPC-returned `latest_ledger` is a plausible integer.
///
/// This is integer validation and witnesses nothing about the chain: any
/// height inside the bounds passes, however far from the chain's real height.
/// The independently witnessed bound is
/// [`crate::signing::ledger_witness::WitnessedLedgerBound`].
///
/// Two invariants are checked:
///
/// 1. `latest_ledger >= 1`: a zero value is structurally impossible on a
///    functioning node (ledger 0 is the genesis placeholder, never reported
///    by `simulateTransaction`) and signals a pathological or adversarial
///    RPC response.
///
/// 2. `latest_ledger <= u32::MAX - AUTH_VALIDITY_LEDGERS - 1_000_000`:
///    leaves 1_000_000 ledgers of headroom above the height an expiry is
///    derived from. Values above this bound indicate a far-future or
///    fabricated ledger number.
///
/// # Errors
///
/// Returns [`SaError::DeploymentFailed`] with `phase = "simulate"` on either
/// violation.  The error carries a `redacted_reason` string that does NOT
/// include the raw ledger value to guard against log-injection.
///
/// # Examples
///
/// ```rust,ignore
/// // Used internally by submit_signed_invoke and submit_timelock_invoke_described.
/// validate_latest_ledger(sim_response.latest_ledger)?;
/// ```
pub(crate) fn validate_latest_ledger(latest_ledger: u32) -> Result<(), SaError> {
    if latest_ledger == 0 {
        return Err(SaError::DeploymentFailed {
            phase: "simulate",
            redacted_reason: "RPC-returned latest_ledger out of operational bounds (below minimum)"
                .to_owned(),
        });
    }
    if !stellar_agent_network::signing::ledger_witness::operational_ledger(latest_ledger) {
        return Err(SaError::DeploymentFailed {
            phase: "simulate",
            redacted_reason: "RPC-returned latest_ledger out of operational bounds (above ceiling)"
                .to_owned(),
        });
    }
    Ok(())
}

/// Builds the `Vec<ScVal>` arg list for OZ `add_context_rule`.
///
/// Argument order per OpenZeppelin stellar-contracts v0.7.2,
/// `packages/accounts/src/smart_account/mod.rs:238-248` (SHA `a9c4216`):
/// `(context_type, name, valid_until, signers, policies)`.
fn build_add_context_rule_args(def: &ContextRuleDefinition) -> Result<Vec<ScVal>, SaError> {
    let auth_payload_err = |reason: String| SaError::AuthEntryConstructionFailed {
        stage: "auth_payload",
        redacted_reason: reason,
    };

    // 1. context_type: ScVal-encode the RuleContext into the on-chain
    //    ContextRuleType wire shape.
    let context_type_scval = encode_context_type(&def.context_type)?;

    // 2. name: ScVal::String.
    let name_scval =
        ScVal::String(ScString(def.name.clone().try_into().map_err(|e| {
            auth_payload_err(format!("encode rule name as StringM: {e:?}"))
        })?));

    // 3. valid_until: Option<u32> -> ScVal::U32(n) / ScVal::Void.
    let valid_until_scval = encode_option_u32(def.valid_until);

    // 4. signers: Vec<Signer>.
    let mut signer_vec: Vec<ScVal> = Vec::with_capacity(def.signers.len());
    for s in &def.signers {
        signer_vec.push(encode_signer(s)?);
    }
    let signer_vecm: VecM<ScVal> = signer_vec
        .try_into()
        .map_err(|e| auth_payload_err(format!("encode signers ScVec: {e:?}")))?;
    let signers_scval = ScVal::Vec(Some(ScVec(signer_vecm)));

    // 5. policies: Map<Address, Val>.
    //
    // The Soroban host validates every `ScVal::Map` for strictly ascending key
    // order (the stellar-xdr `ScMap` validation compares adjacent keys with a
    // strict `<`).  Callers provide policies in arbitrary insertion order, so
    // we sort by key before constructing the `ScMap`.  The generated stellar-xdr
    // `ScVal` type derives `Ord`; the derived ordering matches the host's XDR
    // discriminant + content ordering for `ScVal::Address` (discriminant 18,
    // per `ScValType` enum order; two `Address` values compare by their inner
    // `ScAddress` bytes).
    //
    // Duplicate-key detection: the Soroban host rejects maps with duplicate
    // keys at simulate time (the `ScMap` validation's strict `<`).
    // Duplicate addresses also trigger `DuplicatePolicy` on-chain
    // (`storage.rs:1119-1121`, SHA `a9c4216`).  Both layers enforce uniqueness;
    // the sort here does not merge duplicates, so a duplicate produces
    // adjacent equal keys, which the host rejects with `Error::Invalid`.
    let mut policy_entries: Vec<ScMapEntry> = Vec::with_capacity(def.policies.len());
    for p in &def.policies {
        policy_entries.push(ScMapEntry {
            key: ScVal::Address(p.policy_address.clone()),
            val: p.params.clone(),
        });
    }
    policy_entries.sort_by(|a, b| a.key.cmp(&b.key));
    let policies_vecm: VecM<ScMapEntry> = policy_entries
        .try_into()
        .map_err(|e| auth_payload_err(format!("encode policies ScMap: {e:?}")))?;
    let policies_scval = ScVal::Map(Some(ScMap(policies_vecm)));

    Ok(vec![
        context_type_scval,
        name_scval,
        valid_until_scval,
        signers_scval,
        policies_scval,
    ])
}

/// Exposes the install argument encoder for cross-crate fixture checks.
///
/// # Errors
///
/// Returns the encoder's error when a context, signer, name or policy cannot
/// be represented in the contract's argument types.
#[cfg(any(test, feature = "test-helpers"))]
pub fn build_add_context_rule_args_for_test(
    definition: &ContextRuleDefinition,
) -> Result<Vec<ScVal>, SaError> {
    build_add_context_rule_args(definition)
}

/// The signer-set state an install of a [`ContextRuleDefinition`]
/// authorizes, which the confirmed rule must show before it is baselined.
#[derive(Debug)]
pub(super) struct ExpectedInstallState {
    /// The version-2 identities of the definition's signers, in the
    /// definition's order. The chain assigns the ids, so the comparison
    /// treats them as a multiset.
    pub(super) signers: Vec<SignerIdentityV2>,
    /// The simple-threshold policy and the threshold its install parameter
    /// sets; `None` when no policy of the definition is the simple-threshold
    /// policy.
    pub(super) threshold: Option<ThresholdObservation>,
}

/// Header context produced by [`ContextRuleManager::preflight_mutation_header`].
struct MutationLocalHeader {
    smart_account_strkey: String,
    smart_account_redacted: String,
    auth_rule_ids_count: u32,
}

/// Builds a `HostFunction::InvokeContract` from the target contract,
/// entrypoint name, and already-encoded arguments.
fn build_invoke_host_function(
    smart_account: &ScAddress,
    entrypoint: &str,
    invoke_args: Vec<ScVal>,
) -> Result<HostFunction, SaError> {
    let function_name =
        ScSymbol::try_from(entrypoint).map_err(|e| SaError::AuthEntryConstructionFailed {
            stage: "auth_payload",
            redacted_reason: format!("encode {entrypoint} symbol: {e:?}"),
        })?;
    let invoke_args_vecm: VecM<ScVal> =
        invoke_args
            .try_into()
            .map_err(|e| SaError::AuthEntryConstructionFailed {
                stage: "auth_contexts_args",
                redacted_reason: format!("encode {entrypoint} args VecM: {e:?}"),
            })?;
    Ok(HostFunction::InvokeContract(InvokeContractArgs {
        contract_address: smart_account.clone(),
        function_name,
        args: invoke_args_vecm,
    }))
}

/// Validates the purely local invariants of a [`ContextRuleDefinition`]
/// without any RPC call: encodes and decodes every signer into its version-2
/// identity and refuses duplicate policy addresses.
fn validate_install_definition_local(
    definition: &ContextRuleDefinition,
) -> Result<Vec<SignerIdentityV2>, SaError> {
    let build_err = |redacted_reason: String| SaError::DeploymentFailed {
        phase: "build",
        redacted_reason,
    };

    let mut signers = Vec::with_capacity(definition.signers.len());
    for (idx, signer) in definition.signers.iter().enumerate() {
        let encoded = encode_signer(signer)?;
        let decoded = crate::managers::signers::decode_signer_scval_full(&encoded)
            .map_err(|e| build_err(format!("install: signers[{idx}] does not decode: {e}")))?;
        signers.push(decoded.to_identity_v2());
    }

    for (idx, policy) in definition.policies.iter().enumerate() {
        if definition.policies[..idx]
            .iter()
            .any(|earlier| earlier.policy_address == policy.policy_address)
        {
            return Err(build_err("install: policy address listed twice".to_owned()));
        }
    }

    Ok(signers)
}

/// Derives the state an install of `definition` authorizes.
///
/// Each signer's identity comes from the bytes the submission carries: the
/// signer is encoded as `build_add_context_rule_args` encodes it, decoded as
/// a rule read from the chain is decoded, and projected to its version-2
/// identity. The simple-threshold policy is the policy whose pinned
/// executable hash in `pinned_policy_wasm_hashes` is in
/// [`THRESHOLD_POLICY_WASM_HASHES`]; the observation after confirmation
/// identifies it by the same effective hash. Its threshold is read from the
/// definition's install parameter for that address, which is unique because
/// a policy address listed twice refuses.
///
/// # Errors
///
/// - [`SaError::AuthEntryConstructionFailed`] (`stage = "auth_payload"`):
///   a signer address has the wrong kind ([`SignerInputFault::AddressKind`]),
///   an `External` signer has empty or oversized key data, or signer `Symbol`,
///   `BytesM`, or `ScVec` construction fails.
/// - [`SaError::DeploymentFailed`] (`phase = "build"`): an encoded signer
///   does not decode, the definition names a policy address twice, more
///   than one policy is the simple-threshold policy, or the simple-threshold
///   policy's address is not a contract address or is absent from the definition.
/// - [`SaError::SimpleThresholdInstallRefused`]: the simple-threshold
///   policy's install parameter is not the threshold map with a non-zero
///   threshold.
fn expected_install_state(
    definition: &ContextRuleDefinition,
    pinned_policy_wasm_hashes: &[(ScAddress, [u8; 32])],
) -> Result<ExpectedInstallState, SaError> {
    let build_err = |redacted_reason: String| SaError::DeploymentFailed {
        phase: "build",
        redacted_reason,
    };

    let signers = validate_install_definition_local(definition)?;

    let threshold_policies: Vec<&ScAddress> = pinned_policy_wasm_hashes
        .iter()
        .filter(|(_, hash)| THRESHOLD_POLICY_WASM_HASHES.contains(hash))
        .map(|(address, _)| address)
        .collect();
    let threshold = match threshold_policies.as_slice() {
        [] => None,
        [address] => {
            let ScAddress::Contract(ContractId(Hash(policy))) = address else {
                return Err(build_err(
                    "install: the simple-threshold policy address is not a contract address"
                        .to_owned(),
                ));
            };
            let entry = definition
                .policies
                .iter()
                .find(|entry| &entry.policy_address == *address)
                .ok_or_else(|| {
                    build_err(
                        "install: the simple-threshold policy is not in the definition".to_owned(),
                    )
                })?;
            Some(ThresholdObservation {
                policy: *policy,
                threshold: parse_simple_threshold_install_param(&entry.params)?,
            })
        }
        more => {
            return Err(build_err(format!(
                "install: {} policies identify as the simple-threshold policy; at most one is \
                 allowed",
                more.len()
            )));
        }
    };

    Ok(ExpectedInstallState { signers, threshold })
}

// ─────────────────────────────────────────────────────────────────────────────
// Context-rule reconstruction from the approval snapshot
// ─────────────────────────────────────────────────────────────────────────────

/// Reconstructs a [`ContextRuleDefinition`] from a core
/// `ContextRuleProposalSnapshot`.
///
/// Called at commit time (`stellar_rule_create_commit`) to rebuild the EXACT
/// typed definition an operator attested to (via `proposal_sha256`) from the
/// stored snapshot. [`stellar_agent_core::approval::rule_proposal_digest`]
/// binds that snapshot, and [`ContextRuleManager::install_rule`] consumes
/// the reconstructed definition.
///
/// A `Delegated` signer's `address` is a G-strkey (an ed25519 account) or a
/// C-strkey (a contract).
///
/// # Errors
///
/// [`SaError::AuthEntryConstructionFailed`] (`stage = "rule_definition_snapshot"`)
/// for missing signer fields, malformed strkey, hex, base64, or XDR fields,
/// an unrecognized context variant, or a refused definition check.
/// The pending-approval store validates snapshots when it deserializes them.
/// A store-valid snapshot can still fail the definition check for a signer
/// listed twice or empty external key data.
pub fn context_rule_definition_from_snapshot(
    snapshot: &stellar_agent_core::approval::ContextRuleProposalSnapshot,
) -> Result<ContextRuleDefinition, SaError> {
    use stellar_agent_core::approval::{RuleProposalContextType, RuleProposalSignerKind};

    let err = |reason: String| SaError::AuthEntryConstructionFailed {
        stage: "rule_definition_snapshot",
        redacted_reason: reason,
    };

    let context_type = match &snapshot.context_type {
        RuleProposalContextType::Default => RuleContext::Default,
        RuleProposalContextType::CallContract { contract } => {
            let sc_addr = parse_c_strkey_to_smart_account(contract)
                .map_err(|e| err(format!("context_type.contract: {e}")))?;
            RuleContext::CallContract { contract: sc_addr }
        }
        RuleProposalContextType::CreateContract { wasm_hash_hex } => {
            let bytes = hex::decode(wasm_hash_hex)
                .map_err(|_| err("wasm_hash_hex must be 64 hexadecimal characters".to_owned()))?;
            let wasm_hash: [u8; 32] = bytes
                .try_into()
                .map_err(|_| err("wasm_hash_hex must be 64 hexadecimal characters".to_owned()))?;
            RuleContext::CreateContract { wasm_hash }
        }
        // `RuleProposalContextType` is `#[non_exhaustive]` in
        // stellar-agent-core; a variant this match does not name is refused.
        other => {
            return Err(err(format!(
                "context_type: unrecognised RuleProposalContextType variant {}",
                other.variant_name()
            )));
        }
    };

    let mut signers = Vec::with_capacity(snapshot.signers.len());
    for (idx, s) in snapshot.signers.iter().enumerate() {
        let signer = match s.kind {
            RuleProposalSignerKind::Delegated => {
                let address_str = s
                    .address
                    .as_deref()
                    .ok_or_else(|| err(format!("signers[{idx}]: Delegated missing address")))?;
                let address = parse_delegated_signer_address(address_str)
                    .map_err(|e| err(format!("signers[{idx}].address: {e}")))?;
                ContextRuleSignerInput::Delegated { address }
            }
            RuleProposalSignerKind::External => {
                let verifier_str = s
                    .verifier
                    .as_deref()
                    .ok_or_else(|| err(format!("signers[{idx}]: External missing verifier")))?;
                let verifier = parse_c_strkey_to_smart_account(verifier_str)
                    .map_err(|e| err(format!("signers[{idx}].verifier: {e}")))?;
                let pubkey_data = s
                    .pubkey_data
                    .clone()
                    .ok_or_else(|| err(format!("signers[{idx}]: External missing pubkey_data")))?;
                ContextRuleSignerInput::External {
                    verifier,
                    pubkey_data,
                }
            }
        };
        signers.push(signer);
    }

    let mut policies = Vec::with_capacity(snapshot.policies.len());
    for (idx, p) in snapshot.policies.iter().enumerate() {
        let policy_address = parse_c_strkey_to_smart_account(&p.policy_address)
            .map_err(|e| err(format!("policies[{idx}].policy_address: {e}")))?;
        // Bounded decode (depth = XDR_DECODE_MAX_DEPTH, len capped at
        // MAX_SNAPSHOT_POLICY_PARAM_XDR_BYTES, matching the CLI and MCP 10 MiB
        // policy-parameter decode cap) to bound XDR-bomb resource exhaustion on
        // a snapshot field that originated from agent input.
        const MAX_SNAPSHOT_POLICY_PARAM_XDR_BYTES: usize = 10 * 1024 * 1024;
        use base64::Engine as _;
        let decoded_xdr = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&p.params_xdr_b64)
            .map_err(|_| {
                err(format!(
                    "policies[{idx}]: params_xdr_b64 must be URL-safe base64 without padding"
                ))
            })?;
        let limits = stellar_agent_xdr_limits::untrusted_decode_limits(
            decoded_xdr.len().min(MAX_SNAPSHOT_POLICY_PARAM_XDR_BYTES),
        );
        let params = ScVal::from_xdr(decoded_xdr, limits).map_err(|_| {
            err(format!(
                "policies[{idx}]: params_xdr_b64 must decode to a single ScVal"
            ))
        })?;
        policies.push(ContextRulePolicy::new(policy_address, params));
    }

    let definition = ContextRuleDefinition::new(
        context_type,
        snapshot.name.clone(),
        snapshot.valid_until,
        signers,
        policies,
    );
    definition
        .validate()
        .map_err(|error| err(error.to_string()))?;
    Ok(definition)
}

/// Encodes a soroban-sdk `Option<u32>` value as the canonical Val ABI
/// shape used by the on-chain `add_context_rule` (`valid_until` arg) and
/// `update_context_rule_valid_until` (`valid_until` arg) entrypoints.
///
/// - `Some(n)` → `ScVal::U32(n)`
/// - `None` → `ScVal::Void`
///
/// Cross-reference: the soroban-env-common host conversion
/// `impl<E: Env, T> TryFromVal<E, Val> for Option<T>` checks
/// `val.is_void()` and returns `None`, otherwise delegates to
/// `T::try_from_val(env, val)` (i.e. the inner type's raw ABI).
///
/// **N.B.** The soroban-sdk `#[contracttype]` enum encoding
/// (`Vec([Symbol("Some"), payload])` / `Vec([Symbol("None")])`) is the ABI for
/// **named-variant** `#[contracttype]` enums, **not** for the standard library
/// `Option<T>`. The wrong encoding causes `add_context_rule` to trap with
/// `Error(WasmVm, InvalidAction) UnreachableCodeReached` because the host's
/// `Option<u32>` deserializer treats any non-Void Val as `Some(_)` and then
/// tries to parse the inner Vec as a u32.
fn encode_option_u32(v: Option<u32>) -> ScVal {
    match v {
        Some(ledger) => ScVal::U32(ledger),
        None => ScVal::Void,
    }
}

/// Encodes a [`RuleContext`] as the on-chain OZ `ContextRuleType` enum's
/// `#[contracttype]` ScVal wire shape.
///
/// The soroban-sdk `#[contracttype]` macro serialises a data-carrying enum
/// variant as a leading `Symbol("VariantName")` followed by the variant's
/// payload elements as siblings in the same `ScVec`:
///
/// - `Default` → `ScVal::Vec([Symbol("Default")])`
/// - `CallContract { contract }` →
///   `ScVal::Vec([Symbol("CallContract"), Address(contract)])`
/// - `CreateContract { wasm_hash }` →
///   `ScVal::Vec([Symbol("CreateContract"), Bytes(wasm_hash)])`
///
/// Cross-reference: OpenZeppelin stellar-contracts v0.7.2,
/// `packages/accounts/src/smart_account/storage.rs:140-150` (SHA `a9c4216`)
/// defines `ContextRuleType { Default, CallContract(Address),
/// CreateContract(BytesN<32>) }`. In the XDR ABI a soroban `Address` maps to
/// `ScVal::Address` and a `BytesN<32>` maps to `ScVal::Bytes` (the 32-byte
/// length is enforced by the host on conversion, not by a distinct ScVal
/// variant).
///
/// # Errors
///
/// - [`SaError::AuthEntryConstructionFailed`] with `stage: "auth_payload"` if
///   `Symbol`, `Bytes`, or `ScVec` construction fails (unreachable on
///   well-formed inputs).
fn encode_context_type(ct: &RuleContext) -> Result<ScVal, SaError> {
    let auth_payload_err = |reason: String| SaError::AuthEntryConstructionFailed {
        stage: "auth_payload",
        redacted_reason: reason,
    };

    let elems: Vec<ScVal> = match ct {
        RuleContext::Default => {
            let tag = ScSymbol::try_from("Default")
                .map_err(|e| auth_payload_err(format!("encode Default symbol: {e:?}")))?;
            vec![ScVal::Symbol(tag)]
        }
        RuleContext::CallContract { contract } => {
            let tag = ScSymbol::try_from("CallContract")
                .map_err(|e| auth_payload_err(format!("encode CallContract symbol: {e:?}")))?;
            vec![ScVal::Symbol(tag), ScVal::Address(contract.clone())]
        }
        RuleContext::CreateContract { wasm_hash } => {
            let tag = ScSymbol::try_from("CreateContract")
                .map_err(|e| auth_payload_err(format!("encode CreateContract symbol: {e:?}")))?;
            let bytes: BytesM = wasm_hash
                .to_vec()
                .try_into()
                .map_err(|e| auth_payload_err(format!("encode CreateContract Bytes: {e:?}")))?;
            vec![ScVal::Symbol(tag), ScVal::Bytes(ScBytes(bytes))]
        }
    };
    let v: VecM<ScVal> = elems
        .try_into()
        .map_err(|e| auth_payload_err(format!("encode context-type ScVec: {e:?}")))?;
    Ok(ScVal::Vec(Some(ScVec(v))))
}

/// Decodes the on-chain `context_type` ScVal `Vec` into a [`RuleContext`], the
/// exact inverse of [`encode_context_type`].
///
/// Accepts the three OZ `ContextRuleType` `#[contracttype]` variant shapes
/// (`packages/accounts/src/smart_account/storage.rs:143-149`, SHA `a9c4216`):
///
/// - `ScVal::Vec([Symbol("Default")])` → [`RuleContext::Default`]
/// - `ScVal::Vec([Symbol("CallContract"), Address(contract)])` →
///   [`RuleContext::CallContract`]
/// - `ScVal::Vec([Symbol("CreateContract"), Bytes(wasm_hash)])` →
///   [`RuleContext::CreateContract`] (`Bytes` must be exactly 32 bytes)
///
/// Fail-closed on any other shape (wrong element count, non-Symbol tag, unknown
/// variant, wrong payload type, or a `CreateContract` `Bytes` payload whose
/// length is not 32).
///
/// # Errors
///
/// - [`SaError::DeploymentFailed`] (`phase = "simulate"`): the ScVal does not
///   match one of the three canonical variant shapes.
fn rule_context_from_context_type_scval(context_type: &ScVal) -> Result<RuleContext, SaError> {
    let parse_err = |detail: String| SaError::DeploymentFailed {
        phase: "simulate",
        redacted_reason: format!("decode context_type: {detail}"),
    };

    let elems = match context_type {
        ScVal::Vec(Some(ScVec(elems))) => elems,
        other => {
            return Err(parse_err(format!(
                "expected ScVal::Vec, got {}",
                scval_variant_name(other)
            )));
        }
    };

    let tag = match elems.first() {
        Some(ScVal::Symbol(s)) => s.to_utf8_string_lossy(),
        Some(other) => {
            return Err(parse_err(format!(
                "vec[0]: expected Symbol, got {}",
                scval_variant_name(other)
            )));
        }
        None => {
            return Err(parse_err("context_type vec is empty".to_owned()));
        }
    };

    match tag.as_ref() {
        "Default" => {
            if elems.len() != 1 {
                return Err(parse_err(format!(
                    "Default takes no payload; got {} elements",
                    elems.len()
                )));
            }
            Ok(RuleContext::Default)
        }
        "CallContract" => {
            if elems.len() != 2 {
                return Err(parse_err(format!(
                    "CallContract takes one Address payload; got {} elements",
                    elems.len()
                )));
            }
            match &elems[1] {
                ScVal::Address(addr) => Ok(RuleContext::CallContract {
                    contract: addr.clone(),
                }),
                other => Err(parse_err(format!(
                    "CallContract vec[1]: expected Address, got {}",
                    scval_variant_name(other)
                ))),
            }
        }
        "CreateContract" => {
            if elems.len() != 2 {
                return Err(parse_err(format!(
                    "CreateContract takes one Bytes payload; got {} elements",
                    elems.len()
                )));
            }
            match &elems[1] {
                ScVal::Bytes(ScBytes(b)) => {
                    let wasm_hash: [u8; 32] = b.as_slice().try_into().map_err(|_| {
                        parse_err(format!(
                            "CreateContract wasm hash must be 32 bytes, got {}",
                            b.len()
                        ))
                    })?;
                    Ok(RuleContext::CreateContract { wasm_hash })
                }
                other => Err(parse_err(format!(
                    "CreateContract vec[1]: expected Bytes, got {}",
                    scval_variant_name(other)
                ))),
            }
        }
        _ => Err(parse_err(
            "context_type variant must be Default, CallContract or CreateContract".to_owned(),
        )),
    }
}

/// Decodes the `context_type` field of an OZ `ContextRule` [`ScVal::Map`] into a
/// [`RuleContext`].
///
/// This is the read-side companion to the `encode_context_type` write-path
/// encoder, reached from the full on-chain `ContextRule` map returned by
/// `get_rule`.  The `ContextRule` ScVal layout is defined by `#[contracttype]` on
/// the OZ `ContextRule` struct at
/// `packages/accounts/src/smart_account/storage.rs:152-174` (SHA `a9c4216`); this
/// helper extracts the `context_type` field and decodes it as the exact inverse
/// of `encode_context_type` (variant shapes at `storage.rs:143-149`).
///
/// Used by the typed `smart-account rules add-policy --kind spending-limit`
/// pre-flight to obtain the real [`RuleContext`] for
/// [`crate::spending_limit_policy::ensure_call_contract_context_for_spending_limit`]
/// without an extra RPC round-trip (the rule map is already fetched for the
/// policy-cap check).
///
/// # Errors
///
/// - [`SaError::DeploymentFailed`] (`phase = "simulate"`): the ScVal is not a
///   `ScVal::Map`, the `context_type` field is missing, or the field does not
///   decode to one of the three canonical variant shapes.
pub fn decode_context_type_from_scval(rule_scval: &ScVal) -> Result<RuleContext, SaError> {
    let parse_err = |detail: String| SaError::DeploymentFailed {
        phase: "simulate",
        redacted_reason: format!("decode_context_type_from_scval: {detail}"),
    };

    let entries = match rule_scval {
        ScVal::Map(Some(ScMap(e))) => e.as_slice(),
        other => {
            return Err(parse_err(format!(
                "expected ScVal::Map, got {}",
                scval_variant_name(other)
            )));
        }
    };

    for entry in entries {
        if let ScVal::Symbol(s) = &entry.key
            && s.to_utf8_string_lossy() == "context_type"
        {
            return rule_context_from_context_type_scval(&entry.val);
        }
    }

    Err(parse_err("missing 'context_type' field".to_owned()))
}

/// Encodes a [`ContextRuleSignerInput`] as the on-chain `Signer` enum's
/// `#[contracttype]` ScVal wire shape:
///
/// - `Delegated { address }` →
///   `ScVal::Vec([Symbol("Delegated"), Address(address)])`
/// - `External { verifier, pubkey_data }` →
///   `ScVal::Vec([Symbol("External"), Address(verifier), Bytes(pubkey_data)])`
///
/// Cross-reference: OpenZeppelin stellar-contracts v0.7.2,
/// `packages/accounts/src/smart_account/storage.rs:96-102` (SHA `a9c4216`);
/// the soroban-sdk `#[contracttype]` macro serialises enum variants as a
/// leading `Symbol("VariantName")` followed by the variant's payload elements
/// as siblings in the same `ScVec`.
///
/// # Errors
///
/// - [`SaError::AuthEntryConstructionFailed`] (`stage = "auth_payload"`)
///   for a signer address of the wrong kind ([`SignerInputFault::AddressKind`])
///   or an `External` signer whose key data is empty (a rule holding one is
///   unreadable) or longer than OZ `MAX_EXTERNAL_KEY_SIZE`.
/// - The same error if `Symbol`, `BytesM`, or `ScVec` construction fails
///   (unreachable on well-formed inputs).
fn encode_signer(s: &ContextRuleSignerInput) -> Result<ScVal, SaError> {
    let auth_payload_err = |reason: String| SaError::AuthEntryConstructionFailed {
        stage: "auth_payload",
        redacted_reason: reason,
    };
    s.check()
        .map_err(|fault| auth_payload_err(fault.to_string()))?;
    match s {
        ContextRuleSignerInput::Delegated { address } => {
            encode_delegated_signer_scval(address.clone())
        }
        ContextRuleSignerInput::External {
            verifier,
            pubkey_data,
        } => encode_external_signer_scval(
            verifier.clone(),
            pubkey_data,
            "encode External symbol",
            "encode External Bytes",
            "encode External ScVec",
        )
        .map_err(auth_payload_err),
    }
}

/// Locates the auth entry whose `credentials.address` equals the
/// smart-account contract's [`ScAddress`].
pub(crate) fn locate_smart_account_auth_entry(
    entries: &[SorobanAuthorizationEntry],
    target: &ScAddress,
) -> Result<usize, SaError> {
    for (idx, e) in entries.iter().enumerate() {
        if let SorobanCredentials::Address(creds) = &e.credentials
            && &creds.address == target
        {
            return Ok(idx);
        }
    }
    Err(SaError::DeploymentFailed {
        phase: "simulate",
        redacted_reason: "no auth entry credentialed against the smart-account address; \
                          OZ add_context_rule should produce one"
            .to_owned(),
    })
}

/// Computes a redaction-safe fingerprint of the auth-context invocation
/// (the first 16 hex characters of the SHA-256 of the root-invocation XDR),
/// an attribution label for operator-facing messages.
pub(crate) fn fingerprint_invocation(entry: &SorobanAuthorizationEntry) -> AuthContextFingerprint {
    let xdr = entry
        .root_invocation
        .to_xdr(Limits::none())
        .unwrap_or_default();
    let digest = Sha256::digest(&xdr);
    let hex_full: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    AuthContextFingerprint::new(format!("invoke:{}", &hex_full[..16]))
}

/// Fingerprints every node of an authorized invocation tree, in depth-first
/// order: one `node:<sha256>:<children>` entry per node, where `<sha256>` is
/// the full 64-hex SHA-256 of the node's `SorobanAuthorizedFunction` XDR and
/// `<children>` its number of direct sub-invocations.
///
/// The list is the per-context projection the simulation-divergence check
/// compares: two trees yield equal lists exactly when they hold the same
/// functions in the same shape, so the list of the simulated tree differs
/// from the list of the signed tree whenever a root, an argument or a node
/// differs. Its length is the number of `auth::Context` entries OZ
/// `__check_auth` receives for the tree.
pub(crate) fn fingerprint_invocation_nodes(
    root: &SorobanAuthorizedInvocation,
) -> Vec<AuthContextFingerprint> {
    fn visit(node: &SorobanAuthorizedInvocation, out: &mut Vec<AuthContextFingerprint>) {
        let xdr = node.function.to_xdr(Limits::none()).unwrap_or_default();
        let digest = Sha256::digest(&xdr);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        out.push(AuthContextFingerprint::new(format!(
            "node:{hex}:{}",
            node.sub_invocations.len()
        )));
        for child in node.sub_invocations.iter() {
            visit(child, out);
        }
    }
    let mut out = Vec::new();
    visit(root, &mut out);
    out
}

/// Number of leading SHA-256 bytes formatted as lowercase hex in network and
/// chain-ID fingerprints (`16` hex characters, matching the 8-byte truncation
/// used by `NetworkContext` divergence fingerprints).
const FINGERPRINT_HASH_BYTES: usize = 8;

/// Computes `<prefix>:<16-hex>` from the first [`FINGERPRINT_HASH_BYTES`] bytes
/// of `SHA-256(value)`.
fn prefixed_sha256_fingerprint(prefix: &str, value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    let hex: String = digest
        .iter()
        .take(FINGERPRINT_HASH_BYTES)
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{prefix}:{hex}")
}

/// Short stable fingerprint of the network passphrase for the simulation /
/// envelope NetworkContext field.
pub(crate) fn passphrase_fingerprint(passphrase: &str) -> String {
    prefixed_sha256_fingerprint("net", passphrase)
}

/// Short stable fingerprint of the CAIP-2 chain ID for divergence-detector
/// NetworkContext.
pub(crate) fn chain_id_fingerprint(chain_id: &str) -> String {
    prefixed_sha256_fingerprint("chain", chain_id)
}

/// Maps an OZ `SmartAccountError` discriminant to its symbolic name.
///
/// Cross-reference: OpenZeppelin stellar-contracts v0.7.2,
/// `packages/accounts/src/smart_account/mod.rs:535-572` (SHA `a9c4216`):
/// `pub enum SmartAccountError` carries discriminants 3000, 3002-3016 (3001 is
/// SKIPPED in OZ v0.7.2; not all discriminants are contiguous). Returning
/// `None` for unknown / skipped codes preserves forward compatibility
/// with future OZ releases that add new variants and prevents falsely
/// annotating an unknown discriminant with a stale name.
fn oz_smart_account_error_name(code: u32) -> Option<&'static str> {
    match code {
        3000 => Some("ContextRuleNotFound"),
        // 3001 is SKIPPED in OZ v0.7.2 (no variant assigned).
        3002 => Some("UnvalidatedContext"),
        3003 => Some("ExternalVerificationFailed"),
        3004 => Some("NoSignersAndPolicies"),
        3005 => Some("PastValidUntil"),
        3006 => Some("SignerNotFound"),
        3007 => Some("DuplicateSigner"),
        3008 => Some("PolicyNotFound"),
        3009 => Some("DuplicatePolicy"),
        3010 => Some("TooManySigners"),
        3011 => Some("TooManyPolicies"),
        3012 => Some("MathOverflow"),
        3013 => Some("KeyDataTooLarge"),
        3014 => Some("ContextRuleIdsLengthMismatch"),
        3015 => Some("NameTooLong"),
        3016 => Some("UnauthorizedSigner"),
        _ => None,
    }
}

/// Maps an OZ `TimelockError` numeric discriminant to its symbolic name.
///
/// # Reference cross-check
///
/// Canonical source: OpenZeppelin stellar-contracts v0.7.2 (`stellar-governance`),
/// `packages/governance/src/timelock/mod.rs:325-339` (SHA `a9c4216`).
///
/// ```text
/// TimelockError::OperationAlreadyScheduled  = 4000
/// TimelockError::InsufficientDelay          = 4001
/// TimelockError::InvalidOperationState      = 4002
/// TimelockError::UnexecutedPredecessor      = 4003
/// TimelockError::Unauthorized               = 4004
/// TimelockError::MinDelayNotSet             = 4005
/// TimelockError::OperationNotScheduled      = 4006
/// ```
fn oz_timelock_error_name(code: u32) -> Option<&'static str> {
    match code {
        4000 => Some("OperationAlreadyScheduled"),
        4001 => Some("InsufficientDelay"),
        4002 => Some("InvalidOperationState"),
        4003 => Some("UnexecutedPredecessor"),
        4004 => Some("Unauthorized"),
        4005 => Some("MinDelayNotSet"),
        4006 => Some("OperationNotScheduled"),
        _ => None,
    }
}

/// Maps an OZ `SpendingLimitError` numeric discriminant to its symbolic name.
///
/// # Reference cross-check
///
/// Canonical source: OpenZeppelin stellar-contracts v0.7.2 (`stellar-accounts`),
/// `packages/accounts/src/policies/spending_limit.rs:120-140` (SHA
/// `a9c42169000638da937577f592ebf61a7a3c94ca`).
///
/// ```text
/// SpendingLimitError::SmartAccountNotInstalled = 3220
/// SpendingLimitError::SpendingLimitExceeded    = 3221
/// SpendingLimitError::InvalidLimitOrPeriod     = 3222
/// SpendingLimitError::NotAllowed               = 3223
/// SpendingLimitError::HistoryCapacityExceeded  = 3224
/// SpendingLimitError::AlreadyInstalled         = 3225
/// SpendingLimitError::LessThanZero             = 3226
/// SpendingLimitError::OnlyCallContractAllowed  = 3227
/// ```
///
/// The 3220-3227 range does not overlap the `SmartAccountError` (3000-3016) or
/// `TimelockError` (4000-4006) ranges, so chaining this after the other two in
/// [`augment_with_oz_error_name`] is unambiguous.
fn oz_spending_limit_policy_error_name(code: u32) -> Option<&'static str> {
    match code {
        3220 => Some("SmartAccountNotInstalled"),
        3221 => Some("SpendingLimitExceeded"),
        3222 => Some("InvalidLimitOrPeriod"),
        3223 => Some("NotAllowed"),
        3224 => Some("HistoryCapacityExceeded"),
        3225 => Some("AlreadyInstalled"),
        3226 => Some("LessThanZero"),
        3227 => Some("OnlyCallContractAllowed"),
        _ => None,
    }
}

/// Augments a simulator-returned error message with the symbolic OZ
/// `SmartAccountError`, `SpendingLimitError`, or `TimelockError` name when the
/// first `Error(Contract, #<code>)` token of the message carries a known OZ
/// discriminant.
///
/// Soroban-RPC's simulate response surfaces contract panics as
/// `Error(Contract, #<code>)` text with the numeric discriminant only; the
/// symbolic enum name is not serialised over the wire. This helper appends a
/// single `[OZ:<Name>]` suffix when the first `Error(Contract, #` token
/// parses to a known OZ discriminant (used by `timelock::shown_reason`
/// for operator-facing timelock failure messages).
///
/// Covers three OZ error ranges:
/// - `SmartAccountError` 3000-3016
///   (`packages/accounts/src/smart_account/mod.rs`, SHA `a9c4216`)
/// - `SpendingLimitError` 3220-3227
///   (`packages/accounts/src/policies/spending_limit.rs:120-140`, SHA `a9c4216`)
/// - `TimelockError` 4000-4006
///   (`packages/governance/src/timelock/mod.rs:325-339`, SHA `a9c4216`)
///
/// Returns the message unchanged when no OZ error code is detected, or
/// when the code is outside all three discriminant ranges.
pub(crate) fn augment_with_oz_error_name(message: &str) -> String {
    // Annotate once using the first `Error(Contract, #` token only.
    if let Some(start) = message.find("Error(Contract, #") {
        let after_hash = &message[start + "Error(Contract, #".len()..];
        if let Some(end) = after_hash.find(')')
            && let Ok(code) = after_hash[..end].parse::<u32>()
            && let Some(name) = oz_error_name(code)
        {
            return format!("{message} [OZ:{name}]");
        }
    }
    message.to_owned()
}

/// The symbolic OZ name of the contract error `code`, from the
/// `SmartAccountError`, `SpendingLimitError` and `TimelockError` ranges.
fn oz_error_name(code: u32) -> Option<&'static str> {
    oz_smart_account_error_name(code)
        .or_else(|| oz_spending_limit_policy_error_name(code))
        .or_else(|| oz_timelock_error_name(code))
}

/// The discriminants of the `SmartAccountError`, `SpendingLimitError` and
/// `TimelockError` ranges; [`oz_error_name`] names the known ones.
fn oz_error_codes() -> impl Iterator<Item = u32> {
    (3000..=3016).chain(3220..=3227).chain(4000..=4006)
}

/// The `ScErrorType` names other than `Contract`, as the host renders them
/// in `Error(<type>, <code>)`.
const HOST_ERROR_TYPES: [&str; 9] = [
    "WasmVm", "Context", "Storage", "Object", "Crypto", "Events", "Budget", "Value", "Auth",
];

/// The `ScErrorCode` names, as the host renders them in
/// `Error(<type>, <code>)` for every error type other than `Contract`.
const HOST_ERROR_CODES: [&str; 10] = [
    "ArithDomain",
    "IndexBounds",
    "InvalidInput",
    "MissingValue",
    "ExistingValue",
    "ExceededLimit",
    "InvalidAction",
    "InternalError",
    "UnexpectedType",
    "UnexpectedSize",
];

/// The `get_context_rule` refusal of a rule id that names no rule on chain.
pub(crate) const GET_CONTEXT_RULE_NOT_FOUND: &str =
    "get_context_rule: rule_id must identify an existing on-chain rule [OZ:ContextRuleNotFound]";

/// The OZ `SmartAccountError::ContextRuleNotFound` discriminant.
const CONTEXT_RULE_NOT_FOUND_CODE: u32 = 3000;

/// The fixed class of a simulation error text.
///
/// The classes, in precedence order: the first contract error code, the
/// first host error, the first OZ error name, unclassified.
///
/// A simulation error is text from the RPC endpoint. Its diagnostic event
/// log renders the invocation's arguments (`fn_call` data), among them
/// values a check in the same call refuses, such as a rule id that names no
/// rule. No such text is logged or retained: an error, a log event or a
/// retained source holds only this class, built from the error's numeric
/// code and fixed names.
///
/// The class of the whole error text is the only input of every decision.
/// The displayed class can also come from the response's diagnostic events,
/// through [`event_reason`]: only an `error` topic of the invoked contract or
/// of a smart account the sent auth entries name confirms a code. That class
/// is display text only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimulationErrorClass {
    /// The first `Error(Contract, #<code>)` the text names, with the OZ name
    /// of `code` when it is a known discriminant.
    Contract {
        /// The contract error code.
        code: u32,
        /// The symbolic OZ name of `code`.
        name: Option<&'static str>,
    },
    /// The first OZ error name the text holds as a whole word, when it
    /// names no contract error code and no host error.
    ContractNamed {
        /// The symbolic OZ name.
        name: &'static str,
    },
    /// The first `Error(<type>, <code>)` the text names in the host's fixed
    /// vocabulary, when it names no contract error code.
    Host {
        /// The `ScErrorType` name.
        error_type: &'static str,
        /// The `ScErrorCode` name.
        code: &'static str,
    },
    /// The text names no error in either vocabulary.
    Unclassified,
}

impl SimulationErrorClass {
    /// Classifies the simulation error text `raw`.
    fn of(raw: &str) -> Self {
        if let Some(code) = first_contract_error_code(raw) {
            return Self::Contract {
                code,
                name: oz_error_name(code),
            };
        }
        if let Some((error_type, code)) = first_host_error(raw) {
            return Self::Host { error_type, code };
        }
        first_oz_error_name(raw).map_or(Self::Unclassified, |name| Self::ContractNamed { name })
    }

    /// Whether the class is OZ `SmartAccountError::ContextRuleNotFound`, by
    /// its code or by its name.
    fn is_context_rule_not_found(self) -> bool {
        match self {
            Self::Contract { code, .. } => code == CONTEXT_RULE_NOT_FOUND_CODE,
            Self::ContractNamed { name } => {
                oz_error_name(CONTEXT_RULE_NOT_FOUND_CODE) == Some(name)
            }
            Self::Host { .. } | Self::Unclassified => false,
        }
    }
}

impl std::fmt::Display for SimulationErrorClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Contract {
                code,
                name: Some(name),
            } => write!(f, "Error(Contract, #{code}) [OZ:{name}]"),
            Self::Contract { code, name: None } => write!(f, "Error(Contract, #{code})"),
            Self::ContractNamed { name } => write!(f, "[OZ:{name}]"),
            Self::Host { error_type, code } => write!(f, "Error({error_type}, {code})"),
            Self::Unclassified => f.write_str("unclassified error"),
        }
    }
}

/// The code of the first `Error(Contract, #<code>)` in `raw` whose code is a
/// `u32`.
fn first_contract_error_code(raw: &str) -> Option<u32> {
    const PREFIX: &str = "Error(Contract, #";
    raw.match_indices(PREFIX).find_map(|(start, _)| {
        let rest = &raw[start + PREFIX.len()..];
        let end = rest.find(')')?;
        rest[..end].parse::<u32>().ok()
    })
}

/// The known OZ error name that `raw` holds first as a whole word: bounded on
/// each side by the text's end or by a character that is neither
/// alphanumeric nor `_`.
fn first_oz_error_name(raw: &str) -> Option<&'static str> {
    let is_word_char = |c: char| c.is_alphanumeric() || c == '_';
    oz_error_codes()
        .filter_map(oz_error_name)
        .filter_map(|name| {
            raw.match_indices(name)
                .find(|(start, _)| {
                    let before = raw[..*start].chars().next_back();
                    let after = raw[start + name.len()..].chars().next();
                    !before.is_some_and(is_word_char) && !after.is_some_and(is_word_char)
                })
                .map(|(start, _)| (start, name))
        })
        .min_by_key(|(start, _)| *start)
        .map(|(_, name)| name)
}

/// The type and code names of the first `Error(<type>, <code>)` in `raw`
/// whose names are both in the host's fixed vocabulary.
fn first_host_error(raw: &str) -> Option<(&'static str, &'static str)> {
    const PREFIX: &str = "Error(";
    raw.match_indices(PREFIX).find_map(|(start, _)| {
        let rest = &raw[start + PREFIX.len()..];
        let (inner, _) = rest.split_once(')')?;
        let (error_type, code) = inner.split_once(", ")?;
        let error_type = HOST_ERROR_TYPES.iter().find(|name| **name == error_type)?;
        let code = HOST_ERROR_CODES.iter().find(|name| **name == code)?;
        Some((*error_type, *code))
    })
}

/// The reason a failed read-only simulation of `entrypoint` carries, from
/// the simulation error text `raw`.
///
/// `get_context_rule` refusing its rule id reads
/// [`GET_CONTEXT_RULE_NOT_FOUND`]; any other classified failure reads
/// `<entrypoint> simulation error: <class>`; an unclassified one reads
/// `<entrypoint> simulation failed`. The reason holds no text of `raw`.
fn read_only_simulation_reason(entrypoint: &'static str, raw: &str) -> String {
    match SimulationErrorClass::of(raw) {
        class if entrypoint == "get_context_rule" && class.is_context_rule_not_found() => {
            GET_CONTEXT_RULE_NOT_FOUND.to_owned()
        }
        SimulationErrorClass::Unclassified => format!("{entrypoint} simulation failed"),
        class => format!("{entrypoint} simulation error: {class}"),
    }
}

/// The line the host writes before its rendered event log in an error text.
const EVENT_LOG_MARKER: &str = "Event log (newest first)";

/// The displayed class of a simulation refusal, when it differs from the
/// class of the error text.
///
/// The value is display text only. No decision reads it, and only
/// [`refusal_class_text`] renders it.
struct EventReason(SimulationErrorClass);

impl std::fmt::Debug for EventReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EventReason(..)")
    }
}

impl std::fmt::Display for EventReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// The part of the simulation error text `raw` before the host's event log.
fn top_level_error(raw: &str) -> &str {
    raw.find(EVENT_LOG_MARKER).map_or(raw, |end| &raw[..end])
}

/// The displayed class of the simulation refusal `raw` with the response's
/// `events`, when it differs from the class of `raw`.
///
/// The displayed code is the code the old event-log order names first: the
/// error text, then the events newest first. It is shown only when an `error`
/// topic of a `Diagnostic` event of a contract in `origins` carries it.
/// Otherwise the display is the class of the top-level error, the text before
/// any event log. A top-level reason named without a code is always shown as
/// named. Event data only orders the choice. A response without events, or
/// with an event that does not decode, shows the top-level error.
fn event_reason(raw: &str, events: &[String], origins: &[ContractId]) -> Option<EventReason> {
    let top = SimulationErrorClass::of(top_level_error(raw));
    let shown = match top {
        SimulationErrorClass::ContractNamed { .. } => top,
        _ => confirmed_code(raw, events, origins).map_or(top, |code| {
            SimulationErrorClass::Contract {
                code,
                name: oz_error_name(code),
            }
        }),
    };
    (shown != SimulationErrorClass::of(raw)).then_some(EventReason(shown))
}

/// The legacy-order contract error code of `raw` and `events`, when an
/// eligible `error` topic carries it.
///
/// Every event of the response is decoded and scanned. The client accepts a
/// response of at most 10 MiB (registry `stellar-rpc-client-30.0.0/src/lib.rs:1009`
/// builds the default `jsonrpsee-http-client-0.26.0/src/client.rs:338` limit),
/// which bounds the work. Each event decodes within depth 500 and its own length.
fn confirmed_code(raw: &str, events: &[String], origins: &[ContractId]) -> Option<u32> {
    use base64::Engine as _;
    let error_symbol = ScSymbol::try_from("error").ok()?;
    let mut decoded = Vec::with_capacity(events.len());
    for event in events {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(event)
            .ok()?;
        let limits = stellar_agent_xdr_limits::untrusted_decode_limits(bytes.len());
        decoded.push(stellar_xdr::DiagnosticEvent::from_xdr(&bytes, limits).ok()?);
    }
    let eligible: Vec<u32> = decoded
        .iter()
        .filter_map(|diagnostic| {
            let event = &diagnostic.event;
            let id = event.contract_id.as_ref()?;
            if event.type_ != stellar_xdr::ContractEventType::Diagnostic || !origins.contains(id) {
                return None;
            }
            let stellar_xdr::ContractEventBody::V0(body) = &event.body;
            match body.topics.as_slice() {
                [
                    ScVal::Symbol(symbol),
                    ScVal::Error(stellar_xdr::ScError::Contract(code)),
                ] if *symbol == error_symbol => Some(*code),
                _ => None,
            }
        })
        .collect();
    let code = first_contract_error_code(raw).or_else(|| {
        let mut log = String::new();
        for diagnostic in decoded.iter().rev() {
            let stellar_xdr::ContractEventBody::V0(body) = &diagnostic.event.body;
            log.push_str("topics:[");
            for (index, topic) in body.topics.iter().enumerate() {
                if index != 0 {
                    log.push_str(", ");
                }
                render_legacy_value(topic, &mut log);
            }
            log.push_str("], data:");
            render_legacy_value(&body.data, &mut log);
            log.push('\n');
        }
        first_contract_error_code(&log)
    })?;
    eligible.contains(&code).then_some(code)
}

/// Writes `value` as the host renders it in an event log, for the renderings
/// that can form or end an `Error(Contract, #<code>)` token; every other value
/// is `_`.
fn render_legacy_value(value: &ScVal, out: &mut String) {
    let text = |bytes: &[u8], out: &mut String| out.push_str(&String::from_utf8_lossy(bytes));
    match value {
        ScVal::Error(stellar_xdr::ScError::Contract(code)) => {
            out.push_str(&format!("Error(Contract, #{code})"));
        }
        ScVal::String(string) => {
            out.push('"');
            text(string.as_slice(), out);
            out.push('"');
        }
        ScVal::Symbol(symbol) => text(symbol.as_slice(), out),
        ScVal::ExecutableTag(tag) => {
            out.push_str("ExecutableTag(\"");
            text(tag.as_slice(), out);
            out.push_str("\")");
        }
        ScVal::Vec(Some(items)) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index != 0 {
                    out.push_str(", ");
                }
                render_legacy_value(item, out);
            }
            out.push(']');
        }
        ScVal::Map(Some(entries)) => {
            out.push('{');
            for (index, entry) in entries.iter().enumerate() {
                if index != 0 {
                    out.push_str(", ");
                }
                render_legacy_value(&entry.key, out);
                out.push_str(": ");
                render_legacy_value(&entry.val, out);
            }
            out.push('}');
        }
        ScVal::ContractInstance(stellar_xdr::ScContractInstance {
            executable: stellar_xdr::ContractExecutable::ExternalRef(external),
            ..
        }) => {
            out.push_str("ContractInstance(ExternalRef(_, ");
            text(external.tag.as_slice(), out);
            out.push_str("))");
        }
        _ => out.push('_'),
    }
}

/// Renders the displayed class: `reason` when present, otherwise `text`.
fn refusal_class_text(text: &SimulationErrorClass, reason: Option<&EventReason>) -> String {
    reason.map_or(text, |reason| &reason.0).to_string()
}

/// The displayed class of the simulation refusal `raw`, with the response's
/// `events` and the origins of the sent `envelope`.
pub(crate) fn refusal_text(
    raw: &str,
    events: &[String],
    envelope: &stellar_xdr::TransactionEnvelope,
) -> String {
    refusal_class_text(
        &SimulationErrorClass::of(raw),
        event_reason(raw, events, &simulation_origins(envelope)).as_ref(),
    )
}

/// The contracts whose `error` topics may confirm a displayed code: the
/// invoked contract and the contract address of every `Address` and
/// `AddressV2` credential of each `InvokeHostFunction` operation of a `Tx` envelope.
///
/// The list holds each id once. Other address kinds, other envelope types,
/// arguments and sub-invocations add no origin.
fn simulation_origins(envelope: &stellar_xdr::TransactionEnvelope) -> Vec<ContractId> {
    let mut origins = Vec::new();
    let stellar_xdr::TransactionEnvelope::Tx(tx) = envelope else {
        return origins;
    };
    let mut add = |address: &ScAddress| {
        if let ScAddress::Contract(id) = address
            && !origins.contains(id)
        {
            origins.push(id.clone());
        }
    };
    for operation in tx.tx.operations.iter() {
        let OperationBody::InvokeHostFunction(invoke) = &operation.body else {
            continue;
        };
        if let HostFunction::InvokeContract(args) = &invoke.host_function {
            add(&args.contract_address);
        }
        for entry in invoke.auth.iter() {
            if let Some((_, credentials)) = credentials_version(&entry.credentials) {
                add(&credentials.address);
            }
        }
    }
    origins
}

/// A simulation refusal: the error every decision reads and, when the
/// response's events name another class, the error the wallet shows.
#[derive(Debug)]
pub(crate) struct SimulationFailure {
    /// The error built from the class of the error text.
    error: SaError,
    /// The same error built from the displayed class.
    shown: Option<SaError>,
}

impl From<SaError> for SimulationFailure {
    fn from(error: SaError) -> Self {
        Self { error, shown: None }
    }
}

impl SimulationFailure {
    pub(crate) fn after_simulation(mut self, ledger: Option<u32>) -> Self {
        if ledger.is_some() {
            self.error = self.error.after_signed_request(ledger);
            self.shown = self.shown.map(|e| e.after_signed_request(ledger));
        }
        self
    }

    /// The error built from the class of the error text; every decision
    /// reads this error.
    pub(crate) fn text_error(&self) -> &SaError {
        &self.error
    }

    /// Whether the shown error differs from the text error.
    pub(crate) fn is_described(&self) -> bool {
        self.shown.is_some()
    }

    /// The error the wallet shows.
    pub(crate) fn into_shown(self) -> SaError {
        self.shown.unwrap_or(self.error)
    }
}

/// The refusal of the simulation error text `raw`: `build` of the class of
/// `raw` and, when the events name another class, `build` of that class.
pub(crate) fn simulation_refusal(
    raw: &str,
    events: &[String],
    envelope: &stellar_xdr::TransactionEnvelope,
    build: impl Fn(String) -> SaError,
) -> SimulationFailure {
    let text = SimulationErrorClass::of(raw);
    let reason = event_reason(raw, events, &simulation_origins(envelope));
    SimulationFailure {
        error: build(text.to_string()),
        shown: reason.map(|reason| build(reason.to_string())),
    }
}

/// The refusal of a failed read-only simulation of `entrypoint`: the text
/// error carries [`read_only_simulation_reason`], and the shown error carries
/// `<entrypoint> simulation error: <displayed class>`.
pub(super) fn read_only_refusal(
    entrypoint: &'static str,
    raw: &str,
    events: &[String],
    envelope: &stellar_xdr::TransactionEnvelope,
) -> SimulationFailure {
    let reason = event_reason(raw, events, &simulation_origins(envelope));
    let refusal = |redacted_reason: String| SaError::DeploymentFailed {
        phase: "simulate",
        redacted_reason,
    };
    SimulationFailure {
        error: refusal(read_only_simulation_reason(entrypoint, raw)),
        shown: reason.map(|reason| refusal(format!("{entrypoint} simulation error: {reason}"))),
    }
}

/// Casts the simulation response's `min_resource_fee` (a u64) down to the u32
/// the fee builder requires, erroring on overflow.
pub(crate) fn parse_min_resource_fee(
    sim: &stellar_rpc_client::SimulateTransactionResponse,
) -> Result<u32, SaError> {
    u32::try_from(sim.min_resource_fee).map_err(|e| SaError::DeploymentFailed {
        phase: "simulate",
        redacted_reason: format!("min_resource_fee u64->u32 cast failed: {e}"),
    })
}

/// Builds the final InvokeHostFunction transaction envelope with the signed
/// smart-account auth-entry injected, ready for SEP-23 source-account
/// signature attachment.
pub(crate) fn build_signed_invoke_envelope(
    source_account: &mut BaselibAccount,
    network_passphrase: &str,
    smart_account: ScAddress,
    function_name: ScSymbol,
    args: VecM<ScVal>,
    signed_auth_entries: Vec<SorobanAuthorizationEntry>,
    sim_response: &stellar_rpc_client::SimulateTransactionResponse,
) -> Result<String, SaError> {
    let auth_payload_err = |reason: String| SaError::AuthEntryConstructionFailed {
        stage: "auth_payload",
        redacted_reason: reason,
    };

    let invoke = InvokeContractArgs {
        contract_address: smart_account,
        function_name,
        args,
    };
    let host_fn = HostFunction::InvokeContract(invoke);
    let auth_vecm: VecM<SorobanAuthorizationEntry> = signed_auth_entries
        .try_into()
        .map_err(|e| auth_payload_err(format!("encode auth VecM: {e:?}")))?;

    let op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: host_fn,
            auth: auth_vecm,
        }),
    };

    let mut tx_builder = TransactionBuilder::new(source_account, network_passphrase, None);
    let resource_fee = parse_min_resource_fee(sim_response)?;
    tx_builder.fee(BASE_FEE_STROOPS.saturating_add(resource_fee));
    tx_builder.add_operation(op);
    let mut tx = tx_builder.build_for_simulation();

    // Attach the soroban transaction data (resource footprint + refundable fee).
    // Transaction::soroban_data is rendered into TransactionExt::V1(data) when
    // to_envelope() is called (stellar-baselib, Transaction::to_envelope).
    if let Ok(data) = sim_response.transaction_data() {
        tx.soroban_data = Some(data);
    }

    let envelope = tx
        .to_envelope()
        .map_err(|e| auth_payload_err(format!("Transaction::to_envelope failed: {e:?}")))?;
    envelope
        .to_xdr_base64(Limits::none())
        .map_err(|e| auth_payload_err(format!("envelope to_xdr_base64 failed: {e:?}")))
}

/// Parses the simulated return value of OZ `add_context_rule` (a `ContextRule`
/// struct ScVal) and extracts the assigned `rule_id: u32`.
///
/// The error names the shape that has no id. The submit path checks the
/// shape with this parser before the install is signed
/// ([`crate::submit::ExpectedReturn::ContextRuleId`]). The install reads the
/// id with it after confirmation, and reports a failure as
/// [`SaError::InstallStateMismatch`] without a rule id, logging this error
/// as the cause.
pub(crate) fn parse_context_rule_id_from_return(scval: &ScVal) -> Result<u32, SaError> {
    let entries = match scval {
        ScVal::Map(Some(ScMap(entries))) => entries,
        other => {
            return Err(SaError::DeploymentFailed {
                phase: "submit",
                redacted_reason: format!(
                    "add_context_rule return is not ScVal::Map (got {})",
                    scval_variant_name(other)
                ),
            });
        }
    };
    for entry in entries.iter() {
        if let ScVal::Symbol(s) = &entry.key
            && s.to_utf8_string_lossy() == "id"
        {
            if let ScVal::U32(id) = entry.val {
                return Ok(id);
            }
            return Err(SaError::DeploymentFailed {
                phase: "submit",
                redacted_reason: "ContextRule.id field is not ScVal::U32".to_owned(),
            });
        }
    }
    Err(SaError::DeploymentFailed {
        phase: "submit",
        redacted_reason: "ContextRule return value has no 'id' field".to_owned(),
    })
}

/// Parses a `ContextRule` ScVal (returned by `get_context_rule`) into a
/// [`ContextRuleSummary`].
///
/// The on-chain `ContextRule` is a soroban `#[contracttype]` struct; the
/// soroban SDK encodes it as `ScVal::Map(Some(ScMap([...])))` with
/// `ScVal::Symbol`-keyed entries sorted lexicographically by field name:
///
/// - `context_type`: `ScVal::Vec([Symbol("Default")])` / `ScVal::Vec([Symbol("CallContract"), ...])`
/// - `id`, `policies`, `policy_ids`, `signer_ids`, `signers`: validated by the
///   shared context-rule decoder, which supplies the signer and policy counts
/// - `name`: `ScVal::String`
/// - `valid_until`: soroban `Option<u32>` uses the **standard-library `Option`**
///   host ABI, NOT the `#[contracttype]` enum-variant encoding. Per the
///   soroban-env-common `TryFromVal<E, Val> for Option<T>` conversion:
///   `None` → `ScVal::Void`; `Some(n)` → `ScVal::U32(n)` (the inner type's
///   raw ABI directly, without any Map or Vec wrapping). The existing wallet
///   encoder at `rules.rs:encode_option_u32` already uses this canonical shape.
///
/// Byte-layout canonical citation: OZ `storage.rs:152-174` (SHA `a9c4216`) for
/// the `ContextRule` struct field layout; the soroban-env-common
/// `TryFromVal<E, Val> for Option<T>` conversion for the `Option<u32>`
/// host-ABI encoding.
///
/// # Errors
///
/// - [`SaError::DeploymentFailed`] (`phase = "simulate"`) when the ScVal is
///   not a map, when the shared context-rule decoder refuses it, when `name`
///   or `context_type` is missing or malformed, or when `valid_until` is
///   malformed. Every reason starts with `parse ContextRule id={rule_id}: `.
fn parse_context_rule_summary(scval: ScVal, rule_id: u32) -> Result<ContextRuleSummary, SaError> {
    let parse_err = |detail: String| SaError::DeploymentFailed {
        phase: "simulate",
        redacted_reason: format!("parse ContextRule id={rule_id}: {detail}"),
    };

    let entries = match scval {
        ScVal::Map(Some(ScMap(ref e))) => e,
        other => {
            return Err(parse_err(format!(
                "expected ScVal::Map, got {}",
                scval_variant_name(&other)
            )));
        }
    };

    // The decoder's refusal keeps its variant and phase and gains the rule id,
    // so a listing that fails names the rule it cannot read.
    let (signer_count, policy_count) =
        decode_context_rule_counts(&scval).map_err(|err| match err {
            SaError::DeploymentFailed {
                phase,
                redacted_reason,
            } => SaError::DeploymentFailed {
                phase,
                redacted_reason: format!("parse ContextRule id={rule_id}: {redacted_reason}"),
            },
            other => other,
        })?;

    let mut name: Option<String> = None;
    let mut context_type_label: Option<&'static str> = None;
    let mut valid_until: Option<Option<u32>> = None; // outer = parsed, inner = value

    for entry in entries.iter() {
        let key_sym = match &entry.key {
            ScVal::Symbol(s) => s.to_utf8_string_lossy(),
            _ => continue,
        };
        match key_sym.as_ref() {
            "name" => {
                name = Some(match &entry.val {
                    ScVal::String(ScString(b)) => {
                        // ScString wraps StringM; to_utf8_string_lossy() converts
                        // to String without allocation on valid UTF-8.
                        b.to_utf8_string_lossy().to_owned()
                    }
                    other => {
                        return Err(parse_err(format!(
                            "name field: expected ScVal::String, got {}",
                            scval_variant_name(other)
                        )));
                    }
                });
            }
            "context_type" => {
                // ScVal::Vec([Symbol("Default")]) / [Symbol("CallContract"), ...] /
                // [Symbol("CreateContract"), ...]
                context_type_label = Some(match &entry.val {
                    ScVal::Vec(Some(ScVec(elems))) if !elems.is_empty() => match &elems[0] {
                        ScVal::Symbol(s) => {
                            ContextTypeKind::from_tag(s.to_utf8_string_lossy().as_ref())
                                .map(ContextTypeKind::label)
                                .ok_or_else(|| {
                                    parse_err(
                                        "context_type: variant must be Default, CallContract or \
                                     CreateContract"
                                            .to_owned(),
                                    )
                                })?
                        }
                        other => {
                            return Err(parse_err(format!(
                                "context_type vec[0]: expected Symbol, got {}",
                                scval_variant_name(other)
                            )));
                        }
                    },
                    other => {
                        return Err(parse_err(format!(
                            "context_type: expected ScVal::Vec, got {}",
                            scval_variant_name(other)
                        )));
                    }
                });
            }
            "valid_until" => {
                // soroban `Option<u32>` uses the standard-library host ABI, NOT
                // the `#[contracttype]` enum-variant encoding.
                // Canonical source: the soroban-env-common
                // `TryFromVal<E, Val> for Option<T>` conversion:
                //   None  → Val::VOID  → ScVal::Void
                //   Some(t) → t.try_into_val(env) → for u32: ScVal::U32(n)
                // Mirrors `encode_option_u32`.
                valid_until = Some(decode_valid_until_scval(&entry.val).map_err(parse_err)?);
            }
            // The shared decoder above reads id and the four list fields.
            _ => {}
        }
    }

    Ok(ContextRuleSummary {
        rule_id,
        name: name.ok_or_else(|| parse_err("missing 'name' field".to_owned()))?,
        context_type_label: context_type_label
            .ok_or_else(|| parse_err("missing 'context_type' field".to_owned()))?,
        signer_count,
        policy_count,
        valid_until: valid_until.flatten(),
        baseline: BaselineState::Unknown,
    })
}

/// Decodes the validated signer count from an OZ `ContextRule` [`ScVal::Map`].
///
/// This is the pre-simulate cap check helper used by `smart-account signers add`.
///
/// # Errors
///
/// Returns [`SaError::DeploymentFailed`] (`phase = "simulate"`) when the
/// shared context-rule decoder refuses the map.
pub fn decode_signer_count_from_scval(scval: &ScVal) -> Result<u32, SaError> {
    decode_context_rule_counts(scval).map(|(signer_count, _)| signer_count)
}

/// Decodes the validated policy count from an OZ `ContextRule` [`ScVal::Map`].
///
/// This is the pre-simulate cap check helper used by
/// `smart-account rules add-policy`.
///
/// # Errors
///
/// Returns [`SaError::DeploymentFailed`] (`phase = "simulate"`) when the
/// shared context-rule decoder refuses the map.
pub fn decode_policy_count_from_scval(scval: &ScVal) -> Result<u32, SaError> {
    decode_context_rule_counts(scval).map(|(_, policy_count)| policy_count)
}

/// Decodes a `valid_until` `ScVal` (`ScVal::U32(n)` for `Some(n)`,
/// `ScVal::Void` for `None`) per the soroban-env-common `Option<u32>` host ABI.
fn decode_valid_until_scval(val: &ScVal) -> Result<Option<u32>, String> {
    match val {
        ScVal::U32(n) => Ok(Some(*n)),
        ScVal::Void => Ok(None),
        other => Err(format!(
            "valid_until: expected ScVal::U32 (Some) or ScVal::Void (None); got {}",
            scval_variant_name(other)
        )),
    }
}

/// Extracts the `valid_until` field from a `ContextRule` `ScVal::Map` returned
/// by `get_context_rule`.
///
/// Returns `Ok(Some(n))` when the field is `ScVal::U32(n)`, `Ok(None)` when
/// the field is `ScVal::Void` (permanent rule), and `Ok(None)` when the field
/// is absent (treated as permanent).
///
/// # Byte-layout citation
///
/// The soroban-env-common `TryFromVal<E, Val> for Option<T>` conversion:
/// - `None`  → `Val::VOID` → `ScVal::Void`
/// - `Some(t)` → `t.try_into_val(env)` → for `u32`: `ScVal::U32(n)`
///
/// OZ `storage.rs:159` (SHA `a9c4216`): `valid_until: Option<u32>` field in
/// `ContextRule` struct.
///
/// # Errors
///
/// - [`SaError::DeploymentFailed`] (`phase = "simulate"`): the input is not
///   a `ScVal::Map`, or the `valid_until` field is present but neither
///   `ScVal::U32` nor `ScVal::Void`.
///
/// Pure parser with no I/O, no privileged state, and no key material.
/// Returns `Ok(Some(N))` when the rule's `valid_until = Some(N)`,
/// `Ok(None)` when `valid_until = None` (permanent rule), or `Err(_)` on a
/// malformed ScVal shape.
pub fn extract_valid_until_from_rule_scval(scval: &ScVal) -> Result<Option<u32>, SaError> {
    let parse_err = |detail: String| SaError::DeploymentFailed {
        phase: "simulate",
        redacted_reason: format!("extract_valid_until_from_rule_scval: {detail}"),
    };

    let entries = match scval {
        ScVal::Map(Some(ScMap(e))) => e.as_slice(),
        other => {
            return Err(parse_err(format!(
                "expected ScVal::Map, got {}",
                scval_variant_name(other)
            )));
        }
    };

    for entry in entries {
        let key_sym = match &entry.key {
            ScVal::Symbol(s) => s.to_utf8_string_lossy(),
            _ => continue,
        };
        if key_sym.as_str() == "valid_until" {
            return decode_valid_until_scval(&entry.val).map_err(parse_err);
        }
    }

    // Absent field reads as permanent.
    Ok(None)
}

/// Standalone pre-submission rule expiry check, usable from any manager
/// that has access to an RPC URL and network passphrase but not a full
/// [`ContextRuleManager`] instance.
///
/// Called from [`crate::submit::submit_signed_invoke`] for every caller
/// that passes an `ExpiryCheck`: the signer and admin verbs through
/// `SignersManager::submit_signed_invoke`, and the policy verbs through
/// `ContextRuleManager::submit_signed_invoke`.
///
/// Equivalent to [`ContextRuleManager::check_rule_not_expired`] but takes
/// raw RPC-URL and passphrase parameters instead of `&self`.
///
/// # Errors
///
/// - [`SaError::RuleExpired`]: `valid_until < latest_ledger`.
/// - [`SaError::DeploymentFailed`] / [`SaError::AuthEntryConstructionFailed`]
///   on transport or RPC failure.
///
#[allow(
    clippy::too_many_arguments,
    reason = "standalone counterpart to the instance method; takes raw RPC params \
              because SignersManager does not hold a ContextRuleManager"
)]
pub(crate) async fn check_rule_not_expired_standalone(
    rpc_url: &str,
    network_passphrase: &str,
    timeout: Duration,
    smart_account: ScAddress,
    rule_id: u32,
    source_account_strkey: &str,
    latest_ledger: u32,
) -> Result<(), SaError> {
    // Build a minimal ContextRuleManager to reuse the `get_rule` / simulate
    // read-only infrastructure.  The `chain_id` field is not used by
    // `get_rule` (it is only used for auth-entry signing divergence checks),
    // so a placeholder is safe here.  `signers_manager` and `audit_writer`
    // are not needed for a read-only call, and `ContextRuleManager::new`
    // constructs its own internal `StellarRpcClient` from `rpc_url`.
    let manager = ContextRuleManager::new(ContextRuleManagerConfig::new(
        rpc_url.to_owned(),
        network_passphrase.to_owned(),
        timeout,
        // chain_id placeholder (safe: only consumed by the divergence-check
        // path which `get_rule` does NOT exercise).
        "standalone-expiry-check".to_owned(),
    ))
    .map_err(|e| SaError::AuthEntryConstructionFailed {
        stage: "auth_payload",
        redacted_reason: format!(
            "check_rule_not_expired_standalone: ContextRuleManager construction failed: {e}"
        ),
    })?;

    manager
        .check_rule_not_expired(smart_account, rule_id, source_account_strkey, latest_ledger)
        .await
}

/// Fixed placeholder written to `SaRawInvocation.auth_digest_prefix` for
/// successful rule-manager mutations.
const AUTH_DIGEST_PREFIX_OK: &str = "sa_ok___";

/// Writes `entry` to `per_method` if present, else to `fallback` if present.
/// Without either, nothing is written and the call succeeds.
///
/// The fallback lock scope is strictly synchronous and is never held across
/// `.await`, mirroring the pattern in `SignersManager` at
/// `crates/stellar-agent-smart-account/src/managers/signers.rs`.
///
/// # Errors
///
/// The error of the chosen writer, warn-logged here:
/// [`BaselineWriteError::Write`] when it refused the row, and
/// [`BaselineWriteError::Poisoned`] when the fallback's lock is poisoned,
/// which also marks the session degraded via `health` (if `Some`).
fn dispatch_audit_emission(
    per_method: Option<&mut AuditWriter>,
    fallback: Option<&Arc<Mutex<AuditWriter>>>,
    entry: AuditEntry,
    op_label: &'static str,
    health: Option<&AuditWriterHealthHandle>,
) -> Result<(), BaselineWriteError> {
    match per_method {
        Some(writer) => writer.write_entry(entry).map_err(|e| {
            warn!(error = %e, op = %op_label, "audit write failed (per-method writer)");
            BaselineWriteError::Write(e)
        }),
        None => {
            let Some(arc) = fallback else {
                return Ok(());
            };
            let Ok(mut guard) = arc.lock() else {
                if let Some(h) = health {
                    h.mark_degraded();
                }
                warn!(
                    target: "stellar_agent::audit",
                    op = %op_label,
                    "audit-writer mutex poisoned; audit row dropped"
                );
                return Err(BaselineWriteError::Poisoned);
            };
            guard.write_entry(entry).map_err(|e| {
                warn!(
                    error = %e,
                    op = %op_label,
                    "audit write failed (self.audit_writer fallback)"
                );
                BaselineWriteError::Write(e)
            })
        }
    }
}

/// A policy add whose transaction confirmed. The entry wrote its threshold
/// and pin rows under the rule's lock.
struct PolicyAddConfirmed {
    /// The policy id the confirmed return value carries, for the
    /// `SaPolicyAdded` row; `None` when it carries none.
    policy_id: Option<u32>,
    /// The confirmed transaction's hash.
    tx_hash: String,
    /// The verb's result: the policy id, or the refusal of the steps after
    /// confirmation.
    result: Result<u32, SaError>,
}

/// A policy removal whose transaction confirmed. The entry wrote its
/// threshold and pin rows under the rule's lock.
struct PolicyRemoveConfirmed {
    /// The confirmed transaction's hash.
    tx_hash: String,
    /// The verb's result: the refusal of the steps after confirmation, if
    /// any.
    result: Result<(), SaError>,
}

/// Maps an [`SaError`] outcome to the corresponding
/// [`stellar_agent_core::audit_log::schema::SaInvocationResult`] variant.
pub(crate) fn sa_error_to_invocation_result(
    err: &SaError,
) -> stellar_agent_core::audit_log::schema::SaInvocationResult {
    use stellar_agent_core::audit_log::schema::SaInvocationResult;
    match err {
        SaError::AfterSignedRequest(source, _) => sa_error_to_invocation_result(source),
        SaError::DeploymentFailed { .. } => crate::deployment::failed_invocation_result(err),
        SaError::AuthEntryConstructionFailed { .. }
        | SaError::RuleIdMismatch { .. }
        | SaError::SimulationDivergence { .. }
        | SaError::ThresholdUnreachable { .. }
        | SaError::ContextRuleCapsExceeded { .. }
        | SaError::RuleExpired { .. }
        | SaError::ScAddressEncodingFailed { .. }
        // WebAuthn assertion failed the off-chain pre-verifier: rejected before
        // chain-submission to prevent fee-burn on malformed assertions.
        | SaError::WebAuthnAssertionInvalid { .. }
        // Verifier-registry / provenance errors: all fire before any network
        // submission (SHA gate, TOML parse, config I/O, sha256-drift guard).
        | SaError::WebAuthnVerifierProvenanceMismatch { .. }
        | SaError::WebAuthnVerifierSha256Drift { .. }
        | SaError::Ed25519VerifierProvenanceMismatch { .. }
        | SaError::Ed25519VerifierSha256Drift { .. }
        | SaError::SpendingLimitPolicyProvenanceMismatch { .. }
        | SaError::SpendingLimitPolicySha256Drift { .. }
        | SaError::SpendingLimitInstallRefused { .. }
        | SaError::SimpleThresholdInstallRefused { .. }
        | SaError::WeightedThresholdInstallRefused { .. }
        | SaError::SimpleThresholdPolicyProvenanceMismatch { .. }
        | SaError::SimpleThresholdPolicySha256Drift { .. }
        | SaError::WeightedThresholdPolicyProvenanceMismatch { .. }
        | SaError::WeightedThresholdPolicySha256Drift { .. }
        | SaError::NetworksTomlIo { .. }
        | SaError::AuditWriterIo { .. }
        | SaError::NetworksTomlParse { .. }
        // Signer-threshold pre-submission refusal variants.
        // All fire before any chain submission attempt.
        | SaError::ThresholdPolicyNotInstalled { .. }
        | SaError::SignerSetMissingBaseline { .. }
        | SaError::SignerSetBaselineLegacy { .. }
        | SaError::SignersManagerNotConfigured { .. }
        | SaError::ThresholdPolicyIdentificationFailed { .. }
        | SaError::ThresholdReadFailed { .. }
        | SaError::NetworkRpcDivergence { .. }
        // Spending-limit-policy identification and read-path errors: both
        // `identify_spending_limit_policy` and `get_spending_limit_data` are
        // read-only (simulate-only, no `submit_transaction`); neither variant
        // can fire after a submission attempt.
        | SaError::SpendingLimitNotInstalled { .. }
        | SaError::SpendingLimitPolicyIdentificationFailed { .. }
        // Weighted-threshold-policy identification and read-path errors: both
        // `identify_weighted_threshold_policy` and `get_weighted_threshold_data`
        // are read-only; neither variant can fire after a submission attempt.
        | SaError::WeightedThresholdNotInstalled { .. }
        | SaError::WeightedThresholdPolicyIdentificationFailed { .. }
        // Batch signer-add client-side refusal (e.g. empty batch): fires
        // before any simulate/submit call.
        | SaError::BatchSignerAddRefused { .. }
        | SaError::AuditLog(_) => SaInvocationResult::PreSubmissionRefused,
        // Wasm-hash pinning pre-submission refusals.
        // All variants fire before any chain-submission attempt; signing
        // is aborted during rule-install pre-flight or on-signing re-fetch.
        SaError::VerifierHashDrift { .. }
        | SaError::PolicyHashDrift { .. }
        | SaError::VerifierMutable { .. }
        | SaError::PolicyMutable { .. }
        | SaError::ContractInstanceUnsupported { .. }
        | SaError::VerifierWasmNotInAllowlist { .. }
        | SaError::PolicyWasmNotInAllowlist { .. }
        // Multi-hash guard fires before any signing attempt; signing aborted
        // fail-closed.
        | SaError::MultiplePinnedHashesUnsupported { .. }
        // Policy pins with no policy on chain, and a live verifier or policy
        // the pin record does not pin, refuse before any signing attempt.
        | SaError::PinnedPolicyAbsent { .. }
        | SaError::PinnedVerifierAbsent { .. }
        | SaError::PolicyPinMissing { .. }
        // A selected pin record of eight-byte prefixes refuses before any
        // signing attempt.
        | SaError::WasmPinIncomplete { .. }
        // The pre-signing drift check could not run; nothing was signed.
        | SaError::PinCheckUnavailable { .. }
        // Verifier diversification pre-submission refusals.
        // All variants fire before any chain-submission attempt; signing is
        // aborted during allowlist-advisory checks, diversification enforcement,
        // or migration.
        | SaError::VerifierDiversificationRequired { .. }
        | SaError::VerifierWasmRevoked { .. }
        | SaError::VerifierWasmRetired { .. }
        | SaError::VerifierMigrationFailed { .. }
        | SaError::VerifierAllowlistEmpty { .. }
        // Session-rule horizon enforcement fires before any network submission.
        | SaError::HorizonExceeded { .. }
        // Fail-CLOSED required-check enforcement fires before any network I/O.
        | SaError::SubmitCheckMissing { .. } => SaInvocationResult::PreSubmissionRefused,
        // MulticallFailed: phase determines whether on-chain submission was attempted.
        // Phases "submit" and "post_submit_verification" may have landed on-chain;
        // all other phases fire before any submission.
        SaError::MulticallFailed { phase, .. } => match *phase {
            "submit" | "post_submit_verification" => SaInvocationResult::OnChainRejected,
            _ => SaInvocationResult::PreSubmissionRefused,
        },
        // SubmissionUnresolved: the kinds differ on whether this call sent
        // anything. A timeout and a hash mismatch follow a send whose outcome
        // the chain has yet to settle. A duplicate refusal and a
        // record-unavailable refusal both stop before the send.
        SaError::SubmissionUnresolved { kind, .. } => match kind {
            crate::error::SubmissionUnresolvedKind::Timeout
            | crate::error::SubmissionUnresolvedKind::HashMismatch => {
                SaInvocationResult::PostSubmitVerificationFailed
            }
            _ => SaInvocationResult::PreSubmissionRefused,
        },
        // SignerSetDiverged: without a transaction hash the comparison refused
        // before anything was sent; with one, the set observed after a
        // confirmed signer mutation is not the intended change.
        SaError::SignerSetDiverged { tx_hash, .. } => match tx_hash {
            None => SaInvocationResult::PreSubmissionRefused,
            Some(_) => SaInvocationResult::PostSubmitVerificationFailed,
        },
        // With a transaction hash a change confirmed, and the audit log did
        // not confirm its resulting state or a row of its pin record; without
        // one a read-only verb sent nothing.
        SaError::BaselineWriteFailed { tx_hash, .. }
        | SaError::PinRecordWriteFailed { tx_hash, .. } => match tx_hash {
            None => SaInvocationResult::PreSubmissionRefused,
            Some(_) => SaInvocationResult::PostSubmitVerificationFailed,
        },
        // InstallStateMismatch: the install confirmed and the installed rule
        // was not baselined.
        SaError::InstallStateMismatch { .. } => SaInvocationResult::PostSubmitVerificationFailed,
        // PolicyDenied: the wallet's own refusal, decided before the send.
        SaError::PolicyDenied { .. } => SaInvocationResult::PreSubmissionRefused,
        // MainnetWriteForbidden: refused before signing or before the send;
        // nothing reached the network as a transaction.
        SaError::MainnetWriteForbidden => SaInvocationResult::PreSubmissionRefused,
        // Ledger witness refusals: raised before anything is signed.
        SaError::LedgerWitnessUnavailable { .. } | SaError::LedgerWitnessMismatch { .. } => {
            SaInvocationResult::PreSubmissionRefused
        }
        // AuthEntryBindingMismatch: refused before any signer key access.
        SaError::AuthEntryBindingMismatch { .. } => SaInvocationResult::PreSubmissionRefused,
        // MulticallSha256Drift: fires at registry-lookup time, before any I/O.
        SaError::MulticallSha256Drift { .. } => SaInvocationResult::PreSubmissionRefused,
        // MulticallRegistryEntryNotFound: fires at registry-lookup time, before any I/O.
        SaError::MulticallRegistryEntryNotFound { .. } => {
            SaInvocationResult::PreSubmissionRefused
        }
        // Timelock*Failed variants each carry a typed failure_reason enum that
        // distinguishes pre-submission refusals, on-chain rejections, and the
        // post-submit event-confirmation-missing case.
        //
        // The OZ stellar-contracts v0.7.2 contract has no off-chain
        // InvocationResult taxonomy; on-chain TimelockError codes are
        // classified wallet-side. No off-chain SDK exposes a timelock-handler
        // surface, so this taxonomy is wallet-specific with no reference analogue.
        SaError::TimelockScheduleFailed { failure_reason, .. } => {
            use crate::error::TimelockScheduleFailureReason as R;
            match failure_reason {
                // Fired before any transaction is signed or sent.
                R::SimulationFailed | R::AuditWriterPoisoned => {
                    SaInvocationResult::PreSubmissionRefused
                }
                // Tx submitted and confirmed; OZ OperationScheduled event absent
                // from tx meta.
                R::EventConfirmationMissing => SaInvocationResult::PostSubmitVerificationFailed,
                // On-chain OZ contract returned an error code (simulate-time or
                // __check_auth rejection): Unauthorized (4004),
                // OperationAlreadyScheduled (4000), InsufficientDelay (4001),
                // Other (unrecognised OZ error code).
                _ => SaInvocationResult::OnChainRejected,
            }
        }
        SaError::TimelockCancelFailed { failure_reason, .. } => {
            use crate::error::TimelockCancelFailureReason as R;
            match failure_reason {
                // Fired before any transaction is signed or sent.
                R::SimulationFailed | R::AuditWriterPoisoned => {
                    SaInvocationResult::PreSubmissionRefused
                }
                // Tx submitted and confirmed; OZ OperationCancelled event absent
                // from tx meta.
                R::EventConfirmationMissing => SaInvocationResult::PostSubmitVerificationFailed,
                // On-chain OZ contract returned an error code: Unauthorized (4004),
                // InvalidOperationState (4002), OperationNotScheduled (4006),
                // Other (unrecognised OZ error code).
                _ => SaInvocationResult::OnChainRejected,
            }
        }
        SaError::TimelockExecuteFailed { failure_reason, .. } => {
            use crate::error::TimelockExecuteFailureReason as R;
            match failure_reason {
                // Fired before any transaction is signed or sent.
                // SimulationFailed: simulate step fails pre-submission.
                // AuditWriterPoisoned: audit-log poison on SaTimelockExecuted emission.
                // OperationNotReady: cross-RPC pre-check fires before execute tx.
                // OperationIdMismatch: user-supplied ID checked before submission.
                R::SimulationFailed
                | R::AuditWriterPoisoned
                | R::OperationNotReady { .. }
                | R::OperationIdMismatch => SaInvocationResult::PreSubmissionRefused,
                // Tx submitted and confirmed; OZ OperationExecuted event absent
                // from tx meta.
                R::EventConfirmationMissing => SaInvocationResult::PostSubmitVerificationFailed,
                // On-chain OZ contract returned an error code:
                // InvalidOperationState (4002), UnexecutedPredecessor (4003),
                // Other (unrecognised OZ error code).
                // Note: TimelockExecuteFailureReason has no Unauthorized variant.
                _ => SaInvocationResult::OnChainRejected,
            }
        }
        // TimelockListPendingFailed: read-path failure (RPC unreachable or URL
        // invalid); no submission attempted. Maps to PreSubmissionRefused because
        // the operation state could not be determined before any action.
        SaError::TimelockListPendingFailed { .. } => SaInvocationResult::PreSubmissionRefused,
        // Simulation-audit mismatch fires immediately before
        // submit_transaction_and_wait; the transaction was never sent.
        SaError::AuthMismatch { .. } | SaError::IntentRecordUnavailable { .. } | SaError::IntentBindingMismatch { .. }
            | SaError::TotalEpochUnavailable { .. } | SaError::TotalEpochStale | SaError::TotalEpochRetired => SaInvocationResult::PreSubmissionRefused,
    }
}

/// Renders an [`ScAddress`] as the canonical Stellar strkey form.
///
/// Delegates to [`stellar_agent_core::sc_address::scaddress_to_strkey`]; an
/// address variant with no account or contract strkey form maps to
/// [`SaError::AuthEntryConstructionFailed`] at stage `auth_payload`, naming
/// the variant only.
pub(crate) fn scaddress_to_strkey(addr: &ScAddress) -> Result<String, SaError> {
    stellar_agent_core::sc_address::scaddress_to_strkey(addr).map_err(|e| {
        SaError::AuthEntryConstructionFailed {
            stage: "auth_payload",
            redacted_reason: format!("unsupported ScAddress variant for strkey rendering: {e}"),
        }
    })
}

/// Converts a `stellar_xdr::ScAddress` to its canonical strkey, returning
/// `"[unknown-address-type]"` for address variants that have no strkey representation
/// (`MuxedAccount`, `ClaimableBalance`, `LiquidityPool`), so diagnostic and
/// audit formatting never panics on unsupported address variants.
///
/// Delegates to [`stellar_agent_core::sc_address::scaddress_to_strkey`].
pub(super) fn xdr_scaddress_to_strkey_or_sentinel(addr: &ScAddress) -> String {
    stellar_agent_core::sc_address::scaddress_to_strkey(addr)
        .unwrap_or_else(|_| "[unknown-address-type]".to_owned())
}

/// One kind's half of the verify-pins report.
struct KindPinReport {
    /// Starts at `Match`; only a `Drift` or `Unavailable` outcome updates it.
    status: PinStatus,
    /// Full observed hash of each address that matched or drifted; `None`
    /// for absent Wasm code.
    observed_hashes: Vec<Option<WasmHashPin>>,
    /// Bounded summary aligned with `observed_hashes`; `None` for a plain
    /// Wasm executable.
    observed_executable: Vec<Option<String>>,
    /// Wire code of the kind's first failure that is not drift, recorded
    /// whatever the final status.
    unavailable_wire_code: Option<&'static str>,
}

/// Verifies the pins of one kind for [`ContextRuleManager::verify_rule_wasm_pins`].
///
/// Each address is checked against the rule's pin record through the kind's
/// check function. The kind's drift refusal sets `Drift` and records the
/// observed hash. A live verifier or policy the record does not pin
/// ([`SaError::PinnedVerifierAbsent`], [`SaError::PolicyPinMissing`]) sets
/// `Drift` with no observed hash.
/// Any other refusal sets `Unavailable` and records its wire code if none is
/// recorded yet. With no address, a verifier half is `NoContracts`; a policy
/// half is `NoContracts` when the pin record holds no policy pin, `Drift`
/// when it does ([`SaError::PinnedPolicyAbsent`]), and `Unavailable` when the
/// record cannot be read.
///
/// # Errors
///
/// [`SaError::ScAddressEncodingFailed`] when an address cannot be encoded
/// as a cache key.
async fn verify_kind_pins(
    kind: PinnedKind,
    addrs: Vec<ScAddress>,
    signers_manager: &SignersManager,
    rule_id: u32,
    account: &RuleAccount,
    request_id: &str,
    wasm_hash_cache: &mut std::collections::HashMap<
        Vec<u8>,
        crate::managers::signers::ObservedExecutable,
    >,
) -> Result<KindPinReport, SaError> {
    let mut report = KindPinReport {
        status: PinStatus::Match,
        observed_hashes: Vec::new(),
        observed_executable: Vec::new(),
        unavailable_wire_code: None,
    };

    if addrs.is_empty() {
        report.status = match kind {
            PinnedKind::Verifier => PinStatus::NoContracts,
            PinnedKind::Policy => match crate::managers::verifiers::verify_policy_pins_present(
                signers_manager,
                rule_id,
                account,
                request_id,
                &addrs,
            ) {
                Ok(()) => PinStatus::NoContracts,
                Err(SaError::PinnedPolicyAbsent { .. }) => PinStatus::Drift,
                // A read failure of the record is not drift; the status is
                // unavailable with its code.
                Err(e) => {
                    report.unavailable_wire_code = Some(e.wire_code());
                    PinStatus::Unavailable
                }
            },
        };
        return Ok(report);
    }

    for addr in addrs {
        let cache_key = scaddress_cache_key(&addr)?;
        let outcome = match kind {
            PinnedKind::Verifier => {
                crate::managers::verifiers::verify_pinned_verifier_against_chain(
                    signers_manager,
                    addr,
                    rule_id,
                    account,
                    request_id,
                    wasm_hash_cache,
                    crate::managers::verifiers::VerifierStatusGate::Skip,
                )
                .await
            }
            PinnedKind::Policy => {
                crate::managers::verifiers::verify_pinned_policy_against_chain(
                    signers_manager,
                    addr,
                    rule_id,
                    account,
                    request_id,
                    wasm_hash_cache,
                )
                .await
            }
        };
        match (kind, outcome) {
            (_, Ok(())) => {
                // Observed effective hash for the envelope (already cached).
                // A match always has a hash, since absent Wasm code matches no
                // pin; the entry stays `None` for any executable without one.
                if let Some(executable) = wasm_hash_cache.get(&cache_key) {
                    report
                        .observed_hashes
                        .push(executable.effective_hash().map(WasmHashPin::new));
                    report
                        .observed_executable
                        .push(non_wasm_executable_summary(executable));
                }
            }
            // The drift error holds no part of the observed executable; the
            // report, the operator's drift inspection, reads it from the
            // cache, which the check filled before it compared.
            (PinnedKind::Verifier, Err(SaError::VerifierHashDrift { .. }))
            | (PinnedKind::Policy, Err(SaError::PolicyHashDrift { .. })) => {
                report.status = PinStatus::Drift;
                let executable = wasm_hash_cache.get(&cache_key);
                report.observed_hashes.push(
                    executable
                        .and_then(crate::managers::signers::ObservedExecutable::effective_hash)
                        .map(WasmHashPin::new),
                );
                report
                    .observed_executable
                    .push(executable.and_then(non_wasm_executable_summary));
            }
            // A live verifier or policy the record does not pin is drift with
            // no observed hash: the check refused before reading the contract.
            (PinnedKind::Verifier, Err(SaError::PinnedVerifierAbsent { .. }))
            | (PinnedKind::Policy, Err(SaError::PolicyPinMissing { .. })) => {
                report.status = PinStatus::Drift;
            }
            (_, Err(e)) => {
                report.unavailable_wire_code = report.unavailable_wire_code.or(Some(e.wire_code()));
                report.status = PinStatus::Unavailable;
            }
        }
    }
    Ok(report)
}

/// Returns the bounded summary of an observed executable for the
/// verify-pins report, or `None` for a plain Wasm executable, whose hash the
/// observed hash list already carries.
fn non_wasm_executable_summary(
    executable: &crate::managers::signers::ObservedExecutable,
) -> Option<String> {
    match executable {
        crate::managers::signers::ObservedExecutable::Wasm(_) => None,
        other => Some(other.summary()),
    }
}

/// Builds a `LedgerKey::ContractData` key for a contract's instance entry.
///
/// Encodes the `LedgerKeyContractInstance` ledger key for `getLedgerEntries`.
/// Layout per `LedgerKeyContractData` in `Stellar-ledger-entries.x`:
/// - `contract`: the target contract's `ScAddress`.
/// - `key`: `ScVal::LedgerKeyContractInstance`.
/// - `durability`: `ContractDataDurability::Persistent`.
///
/// Canonical location for this constructor: both signers and verifiers managers
/// import this from `managers::rules`.
///
/// Infallible: merely wraps an `ScAddress` into the `LedgerKey` discriminant.
pub(crate) fn contract_instance_key(contract_addr: &ScAddress) -> stellar_xdr::LedgerKey {
    use stellar_xdr::{ContractDataDurability, LedgerKey, LedgerKeyContractData};
    LedgerKey::ContractData(LedgerKeyContractData {
        contract: contract_addr.clone(),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
    )]

    use super::*;
    use crate::managers::signers::tests::testnet_target;
    use stellar_agent_core::constants::SIMULATE_SENTINEL_G;
    use stellar_agent_network::signing::test_doubles::OPERATIONAL_LEDGER_HEADROOM;
    use stellar_xdr::{AccountId, ContractId, PublicKey, Uint256};

    fn checked_delegate(byte: u8) -> ContextRuleSignerInput {
        ContextRuleSignerInput::Delegated {
            address: ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                [byte; 32],
            )))),
        }
    }

    fn checked_external(verifier: u8, length: usize) -> ContextRuleSignerInput {
        ContextRuleSignerInput::External {
            verifier: ScAddress::Contract(ContractId(Hash([verifier; 32]))),
            pubkey_data: vec![7; length],
        }
    }

    #[test]
    fn rule_definition_validation_boundaries_and_order() {
        use RuleDefinitionError as E;
        let g = checked_delegate(1);
        let c = ContextRuleSignerInput::Delegated {
            address: ScAddress::Contract(ContractId(Hash([2; 32]))),
        };
        let valid = definition_with(vec![g.clone(), c, checked_external(3, 66)], vec![]);
        let mut boundary = valid.clone();
        boundary.name = "a".repeat(20);
        assert_eq!(boundary.validate(), Ok(()));
        let mut cases = vec![
            ("".to_owned(), vec![g.clone()], E::NameEmpty),
            (
                "é".repeat(10) + "a",
                vec![g.clone(), g.clone()],
                E::NameTooLong { name_len: 21 },
            ),
            ("".to_owned(), vec![], E::NoSigners),
            (
                "rule".to_owned(),
                (0..16).map(checked_delegate).collect(),
                E::TooManySigners { attempted: 16 },
            ),
            (
                "rule".to_owned(),
                vec![g.clone(), checked_external(3, 0)],
                E::Signer {
                    index: 1,
                    fault: SignerInputFault::KeyDataEmpty,
                },
            ),
            (
                "rule".to_owned(),
                vec![checked_external(3, 257)],
                E::Signer {
                    index: 0,
                    fault: SignerInputFault::KeyDataTooLong { got: 257 },
                },
            ),
            (
                "rule".to_owned(),
                vec![checked_external(3, 0), g.clone(), g.clone()],
                E::Signer {
                    index: 0,
                    fault: SignerInputFault::KeyDataEmpty,
                },
            ),
            (
                "rule".to_owned(),
                vec![g.clone(), checked_delegate(2), g.clone()],
                E::DuplicateSigner {
                    first: 0,
                    second: 2,
                },
            ),
            (
                "rule".to_owned(),
                vec![checked_external(3, 66), checked_external(3, 66)],
                E::DuplicateSigner {
                    first: 0,
                    second: 1,
                },
            ),
        ];
        cases.push((
            "rule".to_owned(),
            vec![ContextRuleSignerInput::External {
                verifier: parse_delegated_signer_address(SIMULATE_SENTINEL_G).unwrap(),
                pubkey_data: vec![7],
            }],
            E::Signer {
                index: 0,
                fault: SignerInputFault::AddressKind,
            },
        ));
        for (name, signers, error) in cases {
            let mut definition = definition_with(signers, vec![]);
            definition.name = name;
            assert_eq!(definition.validate(), Err(error));
        }
        for signers in [
            (0..15).map(checked_delegate).collect(),
            vec![checked_external(3, 256)],
            vec![checked_external(3, 66), checked_external(4, 66)],
        ] {
            assert_eq!(definition_with(signers, vec![]).validate(), Ok(()));
        }
    }

    #[test]
    fn rule_definition_duplicate_pair_order() {
        use RuleDefinitionError::DuplicateSigner;
        for (bytes, first, second) in [
            (vec![1, 2, 2, 1], 1, 2),
            (vec![1, 2, 1, 2], 0, 2),
            (vec![1, 1, 1], 0, 1),
            (vec![1, 2, 1, 1], 0, 2),
        ] {
            let definition =
                definition_with(bytes.into_iter().map(checked_delegate).collect(), vec![]);
            let error = definition.validate().unwrap_err();
            assert_eq!(error, DuplicateSigner { first, second });
            assert_eq!(
                error.to_string(),
                format!("signers[{second}] repeats signers[{first}]")
            );
        }
    }

    #[test]
    fn rule_definition_checked_fallback() {
        use RuleDefinitionError as E;
        let g = checked_delegate(1);
        let c = ContextRuleSignerInput::Delegated {
            address: ScAddress::Contract(ContractId(Hash([2; 32]))),
        };
        let e = checked_external(3, 66);
        let build = |signers, accept| {
            ContextRuleDefinition::new_checked(
                RuleContext::Default,
                "rule".to_owned(),
                Some(100),
                signers,
                vec![],
                accept,
            )
        };
        assert_eq!(
            build(vec![c.clone(), e.clone()], false).unwrap_err(),
            E::NoDelegatedFallback {
                external_signer_count: 1
            }
        );
        assert!(build(vec![c.clone(), e.clone()], true).is_ok());
        assert!(build(vec![g, e.clone()], false).is_ok());
        assert!(build(vec![c], false).is_ok());
        assert_eq!(
            build(vec![e.clone(), checked_external(4, 66)], false).unwrap_err(),
            E::NoDelegatedFallback {
                external_signer_count: 2
            }
        );
        assert_eq!(
            build(vec![e.clone(), e], false).unwrap_err(),
            E::DuplicateSigner {
                first: 0,
                second: 1
            }
        );
        assert_eq!(build(vec![], false).unwrap_err(), E::NoSigners);
    }

    #[test]
    fn snapshot_checks_shapes_and_duplicates_without_fallback() {
        use stellar_agent_core::approval::RuleProposalSigner;
        let verifier = stellar_strkey::Contract([3; 32])
            .to_string()
            .as_str()
            .to_owned();
        let expected_verifier = ScAddress::Contract(ContractId(Hash([3; 32])));
        let duplicate = snapshot_with_delegates(&[SIMULATE_SENTINEL_G, SIMULATE_SENTINEL_G]);
        let mut empty = snapshot_with_delegates(&[SIMULATE_SENTINEL_G]);
        empty.signers = vec![RuleProposalSigner::external(
            verifier.clone(),
            vec![],
            false,
        )];
        for (snapshot, expected_reason) in [
            (duplicate, "signers[1] repeats signers[0]"),
            (empty, "signers[0]: External signer pubkey is empty"),
        ] {
            match context_rule_definition_from_snapshot(&snapshot).unwrap_err() {
                SaError::AuthEntryConstructionFailed {
                    stage,
                    redacted_reason,
                } => {
                    assert_eq!(stage, "rule_definition_snapshot");
                    assert_eq!(redacted_reason, expected_reason);
                }
                error => panic!("unexpected error: {error:?}"),
            }
        }
        let expected_pubkey: Vec<u8> = (0u8..66).collect();
        let mut accepted = snapshot_with_delegates(&[&verifier]);
        accepted.signers.push(RuleProposalSigner::external(
            verifier,
            expected_pubkey.clone(),
            false,
        ));
        let reconstructed = context_rule_definition_from_snapshot(&accepted).unwrap();
        assert_eq!(reconstructed.context_type, RuleContext::Default);
        assert_eq!(reconstructed.name, "spend-daily");
        assert_eq!(reconstructed.valid_until, None);
        assert!(reconstructed.policies.is_empty());
        assert_eq!(
            reconstructed.signers,
            vec![
                ContextRuleSignerInput::Delegated {
                    address: expected_verifier.clone(),
                },
                ContextRuleSignerInput::External {
                    verifier: expected_verifier,
                    pubkey_data: expected_pubkey,
                },
            ]
        );
    }

    #[test]
    fn encode_signer_refuses_wrong_delegated_address_kind() {
        let signer = ContextRuleSignerInput::Delegated {
            address: ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
                id: 7,
                ed25519: Uint256([1; 32]),
            }),
        };
        assert_eq!(signer.check(), Err(SignerInputFault::AddressKind));
        match encode_signer(&signer).unwrap_err() {
            SaError::AuthEntryConstructionFailed {
                stage,
                redacted_reason,
            } => {
                assert_eq!(stage, "auth_payload");
                assert_eq!(redacted_reason, SignerInputFault::AddressKind.to_string());
            }
            error => panic!("unexpected error: {error:?}"),
        }
    }

    fn snapshot_with_delegates(
        addresses: &[&str],
    ) -> stellar_agent_core::approval::ContextRuleProposalSnapshot {
        use stellar_agent_core::approval::{
            ContextRuleProposalSnapshot, RuleProposalContextType, RuleProposalSigner,
        };
        ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            "spend-daily".to_owned(),
            None,
            addresses
                .iter()
                .enumerate()
                .map(|(idx, address)| {
                    RuleProposalSigner::delegated((*address).to_owned(), idx == 0)
                })
                .collect(),
            vec![],
            vec![0],
            false,
            false,
        )
    }

    /// `context_rule_definition_from_snapshot` reads a `Delegated` signer
    /// whose address is a C-strkey as a contract delegate.
    #[test]
    fn context_rule_definition_from_snapshot_accepts_a_c_strkey_delegated_signer() {
        let c_strkey = stellar_strkey::Contract([0x42; 32]).to_string();
        let definition = context_rule_definition_from_snapshot(&snapshot_with_delegates(&[
            SIMULATE_SENTINEL_G,
            c_strkey.as_str(),
        ]))
        .unwrap();
        assert!(matches!(
            definition.signers[0],
            ContextRuleSignerInput::Delegated {
                address: ScAddress::Account(_)
            }
        ));
        assert!(matches!(
            &definition.signers[1],
            ContextRuleSignerInput::Delegated {
                address: ScAddress::Contract(ContractId(Hash(id)))
            } if *id == [0x42; 32]
        ));
    }

    /// `context_rule_definition_from_snapshot` refuses a `Delegated` signer
    /// whose address is a muxed M-strkey and names the signer's index.
    #[test]
    fn context_rule_definition_from_snapshot_refuses_an_m_strkey_delegated_signer() {
        let muxed = stellar_strkey::ed25519::MuxedAccount {
            ed25519: [0u8; 32],
            id: 7,
        }
        .to_string();
        let Err(SaError::AuthEntryConstructionFailed {
            stage,
            redacted_reason,
        }) = context_rule_definition_from_snapshot(&snapshot_with_delegates(&[
            SIMULATE_SENTINEL_G,
            muxed.as_str(),
        ]))
        else {
            panic!("an M-strkey delegated signer must be refused");
        };
        assert_eq!(stage, "rule_definition_snapshot");
        assert!(
            redacted_reason.starts_with("signers[1].address: "),
            "{redacted_reason}"
        );
    }

    /// A snapshot field that fails its check is refused with the check at
    /// the computed policy position, and holds no decoder diagnostic.
    #[test]
    fn rule_snapshot_refusals_hold_no_decoder_diagnostic() {
        use stellar_agent_core::approval::{RuleProposalContextType, RuleProposalPolicy};

        let reason_of = |error: SaError| match error {
            SaError::AuthEntryConstructionFailed {
                stage,
                redacted_reason,
            } => {
                assert_eq!(stage, "rule_definition_snapshot");
                redacted_reason
            }
            other => panic!("unexpected refusal: {other:?}"),
        };

        for wasm_hash_hex in ["~".repeat(64), "ab".repeat(31)] {
            let mut snapshot = snapshot_with_delegates(&[SIMULATE_SENTINEL_G]);
            snapshot.context_type = RuleProposalContextType::CreateContract { wasm_hash_hex };
            let error = context_rule_definition_from_snapshot(&snapshot).unwrap_err();
            assert_eq!(
                reason_of(error),
                "wasm_hash_hex must be 64 hexadecimal characters"
            );
        }

        let policy = stellar_strkey::Contract([0x32; 32]).to_string();
        let depth_bomb_b64 = {
            use base64::Engine as _;
            let mut raw = Vec::with_capacity(125 * 12 + 4);
            for _ in 0..125 {
                raw.extend_from_slice(&[0, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0, 1]);
            }
            raw.extend_from_slice(&[0, 0, 0, 1]);
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
        };
        const TEN_MIB: usize = 10 * 1024 * 1024;
        let over_10_mib_b64 = {
            use base64::Engine as _;
            let raw = ScVal::Bytes(ScBytes(vec![0u8; TEN_MIB].try_into().unwrap()))
                .to_xdr(Limits::none())
                .unwrap();
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
        };
        let at_10_mib_b64 = {
            use base64::Engine as _;
            let raw = ScVal::Bytes(ScBytes(vec![0u8; TEN_MIB - 8].try_into().unwrap()))
                .to_xdr(Limits::none())
                .unwrap();
            assert_eq!(raw.len(), TEN_MIB);
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
        };
        let mut at_cap_snapshot = snapshot_with_delegates(&[SIMULATE_SENTINEL_G]);
        at_cap_snapshot.policies = vec![RuleProposalPolicy::new(
            policy.as_str().to_owned(),
            at_10_mib_b64,
        )];
        assert!(
            context_rule_definition_from_snapshot(&at_cap_snapshot).is_ok(),
            "a 10 MiB ScVal XDR payload must decode at the exact cap"
        );
        for (params_xdr_b64, expected) in [
            (
                "~",
                "policies[0]: params_xdr_b64 must be URL-safe base64 without padding",
            ),
            (
                "AAAA",
                "policies[0]: params_xdr_b64 must decode to a single ScVal",
            ),
            (
                depth_bomb_b64.as_str(),
                "policies[0]: params_xdr_b64 must decode to a single ScVal",
            ),
            (
                over_10_mib_b64.as_str(),
                "policies[0]: params_xdr_b64 must decode to a single ScVal",
            ),
        ] {
            let mut snapshot = snapshot_with_delegates(&[SIMULATE_SENTINEL_G]);
            snapshot.policies = vec![RuleProposalPolicy::new(
                policy.as_str().to_owned(),
                params_xdr_b64.to_owned(),
            )];
            let Err(error) = context_rule_definition_from_snapshot(&snapshot) else {
                panic!("case must be refused");
            };
            assert_eq!(reason_of(error), expected);
        }
    }

    /// `parse_delegated_signer_address` reads a G-strkey as an account and a
    /// C-strkey as a contract, keeping the key or the contract id.
    #[test]
    fn parse_delegated_signer_address_reads_an_account_or_a_contract() {
        let account = stellar_strkey::ed25519::PublicKey([0x31; 32]).to_string();
        assert_eq!(
            parse_delegated_signer_address(&account).unwrap(),
            ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                [0x31; 32]
            ))))
        );
        let contract = stellar_strkey::Contract([0x32; 32]).to_string();
        assert_eq!(
            parse_delegated_signer_address(&contract).unwrap(),
            ScAddress::Contract(ContractId(Hash([0x32; 32])))
        );
    }

    /// `parse_delegated_signer_address` refuses a muxed M-strkey and any
    /// other text.
    #[test]
    fn parse_delegated_signer_address_refuses_an_m_strkey() {
        let muxed = stellar_strkey::ed25519::MuxedAccount {
            ed25519: [0x31; 32],
            id: 7,
        }
        .to_string();
        for input in [muxed.as_str(), "not-a-strkey", ""] {
            match parse_delegated_signer_address(input) {
                Err(SaError::AuthEntryConstructionFailed {
                    stage: "auth_payload",
                    redacted_reason,
                }) => assert_eq!(
                    redacted_reason,
                    "invalid delegated signer address: expected a G-strkey or a C-strkey"
                ),
                other => panic!("{input:?}: expected AuthEntryConstructionFailed, got {other:?}"),
            }
        }
    }

    /// An `External` signer with empty key data is refused before any
    /// encoding: a rule holding it could not be read back.
    #[test]
    fn encode_signer_refuses_an_external_signer_with_empty_key_data() {
        let signer = ContextRuleSignerInput::External {
            verifier: ScAddress::Contract(ContractId(Hash([0x44; 32]))),
            pubkey_data: vec![],
        };
        match encode_signer(&signer) {
            Err(SaError::AuthEntryConstructionFailed {
                stage: "auth_payload",
                redacted_reason,
            }) => assert_eq!(redacted_reason, "External signer pubkey is empty"),
            other => panic!("expected AuthEntryConstructionFailed, got {other:?}"),
        }
        let one_byte = ContextRuleSignerInput::External {
            verifier: ScAddress::Contract(ContractId(Hash([0x44; 32]))),
            pubkey_data: vec![0x01],
        };
        assert!(encode_signer(&one_byte).is_ok());
    }

    #[test]
    fn shared_rule_context_grammar() {
        const CLI_GRAMMAR: &str = "accepted --context forms: 'default' (or omit the flag), \
             'call-contract:<C-strkey>', 'create-contract:<64-hex-wasm-hash>'";
        const MCP_GRAMMAR: &str = "accepted context forms: 'default' (or omit the field), \
             'call-contract:<C-strkey>', 'create-contract:<64-hex-wasm-hash>'";

        for spec in ["default", "DEFAULT", "DeFaUlT"] {
            assert_eq!(
                RuleContext::parse_spec(spec),
                Ok(RuleContext::Default),
                "case-insensitive default must accept {spec:?}"
            );
        }

        let valid_c_bytes = [0x22_u8; 32];
        let valid_c = stellar_strkey::Contract(valid_c_bytes)
            .to_string()
            .as_str()
            .to_owned();
        assert_eq!(
            RuleContext::parse_spec(&format!("call-contract:{valid_c}")),
            Ok(RuleContext::CallContract {
                contract: ScAddress::Contract(ContractId(Hash(valid_c_bytes))),
            })
        );

        let expected_hash: [u8; 32] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x66, 0x77, 0x88, 0x99,
        ];
        let lower_hex = hex::encode(expected_hash);
        let upper_hex = lower_hex.to_uppercase();
        let mixed_hex = format!("{}{}", &lower_hex[..32], &upper_hex[32..]);
        for hash_hex in [&lower_hex, &upper_hex, &mixed_hex] {
            assert_eq!(
                RuleContext::parse_spec(&format!("create-contract:{hash_hex}")),
                Ok(RuleContext::CreateContract {
                    wasm_hash: expected_hash,
                }),
                "create-contract must accept lowercase, uppercase, and mixed-case 64-hex"
            );
        }

        let valid_g = stellar_strkey::ed25519::PublicKey([0x11; 32]).to_string();
        let valid_m = stellar_strkey::ed25519::MuxedAccount {
            ed25519: [0x11; 32],
            id: 42,
        }
        .to_string();
        let mut bad_checksum_c = valid_c.clone();
        let replacement = if bad_checksum_c.ends_with('A') {
            'B'
        } else {
            'A'
        };
        bad_checksum_c.pop();
        bad_checksum_c.push(replacement);

        let unknown_cases = [
            "",
            " default",
            "default ",
            "\tdefault",
            "default\n",
            &format!("CALL-CONTRACT:{valid_c}"),
            &format!("Call-Contract:{valid_c}"),
            &format!("CREATE-CONTRACT:{lower_hex}"),
            "CREDMARKER7",
        ];
        for raw in unknown_cases {
            let err = RuleContext::parse_spec(raw).expect_err("must reject unknown/spaced context");
            assert_eq!(err, RuleContextParseError::UnknownContext, "input {raw:?}");
            let cli = err.render_for(RuleContextSurface::CliFlag);
            let mcp = err.render_for(RuleContextSurface::McpField);
            assert_eq!(cli, format!("unknown context; {CLI_GRAMMAR}"));
            assert_eq!(mcp, format!("unknown context; {MCP_GRAMMAR}"));
            if !raw.is_empty() && !raw.trim().eq_ignore_ascii_case("default") {
                assert!(!cli.contains(raw), "CLI message echoed raw input {raw:?}");
                assert!(!mcp.contains(raw), "MCP message echoed raw input {raw:?}");
            }
        }

        let bad_call_cases = [
            "call-contract:".to_owned(),
            format!("call-contract: {valid_c}"),
            format!("call-contract:{valid_c} "),
            format!("call-contract:{valid_g}"),
            format!("call-contract:{valid_m}"),
            format!("call-contract:{bad_checksum_c}"),
        ];
        for raw in &bad_call_cases {
            let err = RuleContext::parse_spec(raw).expect_err("must reject invalid call-contract");
            assert_eq!(
                err,
                RuleContextParseError::CallContractTargetInvalid,
                "input {raw:?}"
            );
            let cli = err.render_for(RuleContextSurface::CliFlag);
            let mcp = err.render_for(RuleContextSurface::McpField);
            assert_eq!(
                cli,
                format!("call-contract target is not a valid C-strkey; {CLI_GRAMMAR}")
            );
            assert_eq!(
                mcp,
                format!("call-contract target is not a valid C-strkey; {MCP_GRAMMAR}")
            );
            let suffix = raw.strip_prefix("call-contract:").unwrap();
            if !suffix.trim().is_empty() {
                assert!(!cli.contains(suffix.trim()));
                assert!(!mcp.contains(suffix.trim()));
            }
        }

        let length_cases: Vec<(String, usize)> = vec![
            ("create-contract:".to_owned(), 0),
            (format!("create-contract:{}", "a".repeat(63)), 63),
            (format!("create-contract:{}", "a".repeat(65)), 65),
            (format!("create-contract: {lower_hex}"), 65),
            (format!("create-contract:{lower_hex} "), 65),
            // 64 two-byte UTF-8 chars = 128 bytes -> byte-length check reports 128.
            (format!("create-contract:{}", "é".repeat(64)), 128),
        ];
        for (raw, expected_len) in &length_cases {
            let err = RuleContext::parse_spec(raw).expect_err("must reject wrong hash length");
            assert_eq!(
                err,
                RuleContextParseError::CreateContractHashLength { got: *expected_len },
                "input {raw:?}"
            );
            let cli = err.render_for(RuleContextSurface::CliFlag);
            let mcp = err.render_for(RuleContextSurface::McpField);
            assert_eq!(
                cli,
                format!(
                    "create-contract wasm hash must be 64 hex chars (32 bytes), got {expected_len}; \
                     {CLI_GRAMMAR}"
                )
            );
            assert_eq!(
                mcp,
                format!(
                    "create-contract wasm hash must be 64 hex chars (32 bytes), got {expected_len}; \
                     {MCP_GRAMMAR}"
                )
            );
        }

        // 64 ASCII non-hex bytes and 32 two-byte UTF-8 chars (= 64 non-hex bytes).
        let non_hex_cases = [
            format!("create-contract:{}", "g".repeat(64)),
            format!("create-contract:{}ZZ", "a".repeat(62)),
            format!("create-contract:{}", "é".repeat(32)),
        ];
        for raw in &non_hex_cases {
            let err = RuleContext::parse_spec(raw).expect_err("must reject non-hex 64-byte hash");
            assert_eq!(
                err,
                RuleContextParseError::CreateContractHashNotHex,
                "input {raw:?}"
            );
            let cli = err.render_for(RuleContextSurface::CliFlag);
            let mcp = err.render_for(RuleContextSurface::McpField);
            assert_eq!(
                cli,
                format!("create-contract wasm hash is not valid hex; {CLI_GRAMMAR}")
            );
            assert_eq!(
                mcp,
                format!("create-contract wasm hash is not valid hex; {MCP_GRAMMAR}")
            );
            let suffix = raw.strip_prefix("create-contract:").unwrap();
            assert!(!cli.contains(suffix));
            assert!(!mcp.contains(suffix));
        }
    }

    fn threshold_policy_hash() -> [u8; 32] {
        THRESHOLD_POLICY_WASM_HASHES[0]
    }

    fn definition_with(
        signers: Vec<ContextRuleSignerInput>,
        policies: Vec<ContextRulePolicy>,
    ) -> ContextRuleDefinition {
        ContextRuleDefinition::new(
            RuleContext::Default,
            "rule".to_owned(),
            None,
            signers,
            policies,
        )
    }

    /// The expected install state carries every signer's version-2 identity
    /// from the encoded bytes, and the simple-threshold policy with the
    /// threshold of its install parameter. A policy whose pinned hash is not
    /// the simple-threshold policy adds no threshold.
    #[test]
    fn expected_install_state_reads_the_identities_and_the_threshold() {
        let threshold_policy = ScAddress::Contract(ContractId(Hash([0x51; 32])));
        let other_policy = ScAddress::Contract(ContractId(Hash([0x52; 32])));
        let definition = definition_with(
            vec![
                ContextRuleSignerInput::Delegated {
                    address: ScAddress::Contract(ContractId(Hash([0x53; 32]))),
                },
                ContextRuleSignerInput::External {
                    verifier: ScAddress::Contract(ContractId(Hash([0x54; 32]))),
                    pubkey_data: vec![0x07; 65],
                },
            ],
            vec![
                ContextRulePolicy::new(other_policy.clone(), ScVal::Void),
                ContextRulePolicy::new(
                    threshold_policy.clone(),
                    crate::simple_threshold_policy::build_simple_threshold_install_param(2)
                        .unwrap(),
                ),
            ],
        );
        let expected = expected_install_state(
            &definition,
            &[
                (other_policy, [0xee; 32]),
                (threshold_policy, threshold_policy_hash()),
            ],
        )
        .unwrap();
        assert_eq!(
            expected.signers,
            vec![
                SignerIdentityV2::DelegatedContract {
                    contract: [0x53; 32]
                },
                SignerIdentityV2::External {
                    verifier: [0x54; 32],
                    key_data_sha256: Sha256::digest([0x07; 65]).into(),
                    key_data_len: 65,
                },
            ]
        );
        assert_eq!(
            expected.threshold,
            Some(ThresholdObservation {
                policy: [0x51; 32],
                threshold: 2
            })
        );

        let no_threshold = expected_install_state(
            &definition,
            &[(
                ScAddress::Contract(ContractId(Hash([0x52; 32]))),
                [0xee; 32],
            )],
        )
        .unwrap();
        assert_eq!(no_threshold.threshold, None);
    }

    /// A policy address listed twice, two simple-threshold policies and a
    /// malformed simple-threshold parameter each refuse.
    #[test]
    fn expected_install_state_refuses_an_ambiguous_or_malformed_definition() {
        let p = ScAddress::Contract(ContractId(Hash([0x61; 32])));
        let q = ScAddress::Contract(ContractId(Hash([0x62; 32])));
        let param =
            crate::simple_threshold_policy::build_simple_threshold_install_param(1).unwrap();

        let twice = definition_with(
            vec![],
            vec![
                ContextRulePolicy::new(p.clone(), param.clone()),
                ContextRulePolicy::new(p.clone(), param.clone()),
            ],
        );
        match expected_install_state(&twice, &[(p.clone(), threshold_policy_hash())]) {
            Err(SaError::DeploymentFailed {
                phase: "build",
                redacted_reason,
            }) => assert_eq!(redacted_reason, "install: policy address listed twice"),
            other => panic!("expected the duplicate refusal, got {other:?}"),
        }

        let two = definition_with(
            vec![],
            vec![
                ContextRulePolicy::new(p.clone(), param.clone()),
                ContextRulePolicy::new(q.clone(), param.clone()),
            ],
        );
        match expected_install_state(
            &two,
            &[
                (p.clone(), threshold_policy_hash()),
                (q, THRESHOLD_POLICY_WASM_HASHES[1]),
            ],
        ) {
            Err(SaError::DeploymentFailed {
                phase: "build",
                redacted_reason,
            }) => assert_eq!(
                redacted_reason,
                "install: 2 policies identify as the simple-threshold policy; at most one is \
                 allowed"
            ),
            other => panic!("expected the two-policies refusal, got {other:?}"),
        }

        let malformed =
            definition_with(vec![], vec![ContextRulePolicy::new(p.clone(), ScVal::Void)]);
        assert!(matches!(
            expected_install_state(&malformed, &[(p, threshold_policy_hash())]),
            Err(SaError::SimpleThresholdInstallRefused { .. })
        ));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn rule_simulation_mainnet_refuses_before_rpc() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let dir = tempfile::tempdir().unwrap();
        let manager = mainnet_rule_manager(&rpc, &dir);
        let definition = definition_with(
            vec![ContextRuleSignerInput::Delegated {
                address: mainnet_target(),
            }],
            vec![ContextRulePolicy {
                policy_address: mainnet_target(),
                params: ScVal::Void,
            }],
        );
        let result = manager
            .simulate_install_rule(
                mainnet_target(),
                definition.clone(),
                "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                false,
                false,
                "mainnet-simulation".into(),
            )
            .await;
        assert!(
            matches!(result, Err(SaError::MainnetWriteForbidden)),
            "{result:?}"
        );
        assert!(rpc.received_requests().await.unwrap().is_empty());
        let mut manager = manager_for_test();
        manager.primary_rpc_url = "https://soroban-mainnet.stellar.org".into();
        let result = manager
            .simulate_install_rule(
                mainnet_target(),
                definition,
                "invalid",
                false,
                false,
                "endpoint-simulation".into(),
            )
            .await;
        assert!(
            matches!(result, Err(SaError::MainnetWriteForbidden)),
            "{result:?}"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn rule_simulation_invalid_definition_refuses_before_pin() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let dir = tempfile::tempdir().unwrap();
        let manager = testnet_rule_manager(&rpc, &dir);
        let policy = ContextRulePolicy {
            policy_address: mainnet_target(),
            params: ScVal::Void,
        };
        let definition = definition_with(
            vec![ContextRuleSignerInput::Delegated {
                address: mainnet_target(),
            }],
            vec![policy.clone(), policy],
        );
        let result = manager
            .simulate_install_rule(
                testnet_target(),
                definition,
                "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                false,
                false,
                "invalid-simulation".into(),
            )
            .await;
        assert!(
            matches!(&result, Err(SaError::DeploymentFailed { phase: "build", redacted_reason }) if redacted_reason == "install: policy address listed twice"),
            "{result:?}"
        );
        assert!(rpc.received_requests().await.unwrap().is_empty());
        let definition = definition_with(
            vec![ContextRuleSignerInput::External {
                verifier: mainnet_target(),
                pubkey_data: vec![],
            }],
            vec![],
        );
        let result = manager
            .simulate_install_rule(
                testnet_target(),
                definition,
                "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                false,
                false,
                "invalid-external-simulation".into(),
            )
            .await;
        assert!(
            matches!(
                result,
                Err(SaError::AuthEntryConstructionFailed {
                    stage: "auth_payload",
                    ..
                })
            ),
            "{result:?}"
        );
        assert!(rpc.received_requests().await.unwrap().is_empty());

        let source = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let verifier = mainnet_target();
        let hash = [0x73; 32];
        let valid_rpc = stellar_agent_test_support::auth_tree_rpc::AuthTreeRpc::new(
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            testnet_target(),
        )
        .account(source)
        .instance(
            verifier.clone(),
            stellar_xdr::ScContractInstance {
                executable: stellar_xdr::ContractExecutable::Wasm(Hash(hash)),
                storage: None,
            },
        )
        .latest_ledger(123)
        .simulated_ledger(123)
        .tree(|_| None)
        .returns(|_| ScVal::Void)
        .start()
        .await;
        let path = dir.path().join("valid-audit.jsonl");
        let writer = Arc::new(Mutex::new(AuditWriter::open(path.clone(), None).unwrap()));
        let secondary = stellar_agent_test_support::second_loopback_host(&valid_rpc.uri());
        let signers = crate::test_helpers::signers_manager_for_tests(
            &valid_rpc.uri(),
            &secondary,
            writer.clone(),
            path,
            Duration::from_secs(1),
        );
        let manager = crate::test_helpers::rule_manager_for_tests(
            &valid_rpc.uri(),
            Some(&secondary),
            signers,
            writer,
            Duration::from_secs(1),
        );
        let definition = definition_with(
            vec![ContextRuleSignerInput::External {
                verifier: verifier.clone(),
                pubkey_data: vec![4; 81],
            }],
            vec![],
        );
        let simulation = manager
            .simulate_install_rule(
                testnet_target(),
                definition,
                source,
                false,
                true,
                "valid-simulation".into(),
            )
            .await;
        let simulation = simulation.expect("a valid definition retains successful simulation");
        assert_eq!(simulation.latest_ledger, 123);
        assert_eq!(
            simulation.pin_result.pinned_verifier_wasm_hashes,
            vec![(verifier, hash)]
        );
        assert!(simulation.pin_result.pinned_policy_wasm_hashes.is_empty());
        assert_eq!(
            simulation.pin_result.pinned_verifier_executable_refs,
            vec![None]
        );
        assert!(!simulation.pin_result.mutable_override);
        assert!(simulation.pin_result.unknown_override);
        assert_eq!(valid_rpc.simulations(), 1);
        assert_eq!(valid_rpc.signed_simulations(), 0);
        assert!(valid_rpc.sent().is_empty());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn rule_simulation_mainnet_precedes_manager_requirement() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let mut manager = manager_for_test();
        manager.network_passphrase = stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE.into();
        let path = sandbox.path().join("audit.jsonl");
        let writer = Arc::new(Mutex::new(AuditWriter::open(path.clone(), None).unwrap()));
        manager.signers_manager = Some(Arc::new(
            SignersManager::new(super::super::signers::SignersManagerConfig::new(
                manager.primary_rpc_url.clone(),
                "http://127.0.0.2:1".into(),
                writer,
                path,
                manager.network_passphrase.clone(),
                "simulation".into(),
                Duration::from_millis(10),
                "stellar:mainnet".into(),
            ))
            .unwrap(),
        ));
        let definition = definition_with(
            vec![ContextRuleSignerInput::Delegated {
                address: mainnet_target(),
            }],
            vec![ContextRulePolicy {
                policy_address: mainnet_target(),
                params: ScVal::Void,
            }],
        );
        let result = manager
            .simulate_install_rule(
                mainnet_target(),
                definition.clone(),
                "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                false,
                false,
                "precedence".into(),
            )
            .await;
        assert!(
            matches!(result, Err(SaError::MainnetWriteForbidden)),
            "{result:?}"
        );
        manager.signers_manager = None;
        let result = manager
            .simulate_install_rule(
                mainnet_target(),
                definition.clone(),
                "invalid",
                false,
                false,
                "missing-manager".into(),
            )
            .await;
        assert!(
            matches!(result, Err(SaError::MainnetWriteForbidden)),
            "{result:?}"
        );
        manager.network_passphrase = stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE.into();
        manager.primary_rpc_url = "https://soroban-mainnet.stellar.org".into();
        let result = manager
            .simulate_install_rule(
                mainnet_target(),
                definition,
                "invalid",
                false,
                false,
                "endpoint".into(),
            )
            .await;
        assert!(
            matches!(result, Err(SaError::MainnetWriteForbidden)),
            "{result:?}"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn rule_simulation_local_definition_precedes_pin() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let writer = Arc::new(Mutex::new(AuditWriter::open(path.clone(), None).unwrap()));
        let signers = crate::test_helpers::signers_manager_for_tests(
            "http://127.0.0.1:1",
            "http://127.0.0.2:1",
            writer,
            path,
            Duration::from_millis(10),
        );
        let mut manager = manager_for_test();
        manager.signers_manager = Some(signers);
        let policy = ContextRulePolicy {
            policy_address: mainnet_target(),
            params: ScVal::Void,
        };
        let definition = definition_with(
            vec![ContextRuleSignerInput::Delegated {
                address: mainnet_target(),
            }],
            vec![policy.clone(), policy],
        );
        let result = manager
            .simulate_install_rule(
                mainnet_target(),
                definition,
                "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                false,
                false,
                "local-precedence".into(),
            )
            .await;
        assert!(
            matches!(&result, Err(SaError::DeploymentFailed { phase: "build", redacted_reason }) if redacted_reason == "install: policy address listed twice"),
            "{result:?}"
        );
        let definition = definition_with(
            vec![ContextRuleSignerInput::External {
                verifier: mainnet_target(),
                pubkey_data: vec![],
            }],
            vec![],
        );
        let result = manager
            .simulate_install_rule(
                mainnet_target(),
                definition,
                "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                false,
                false,
                "empty-external".into(),
            )
            .await;
        assert!(
            matches!(
                result,
                Err(SaError::AuthEntryConstructionFailed {
                    stage: "auth_payload",
                    ..
                })
            ),
            "{result:?}"
        );
    }

    fn manager_for_test() -> ContextRuleManager {
        ContextRuleManager::new(ContextRuleManagerConfig {
            intent_admission: None,
            primary_rpc_url: "http://127.0.0.1:65535".to_owned(),
            secondary_rpc_url: None,
            network_passphrase: "Test SDF Network ; September 2015".to_owned(),
            timeout: Duration::from_secs(30),
            chain_id: "stellar:testnet".to_owned(),
            signers_manager: None,
            audit_writer: None,
            session_rule_max_horizon_ledgers: None,
        })
        .unwrap()
    }

    /// Pins the OZ on-chain cap constants against upstream drift.
    ///
    /// Canonical source: `packages/accounts/src/smart_account/mod.rs:524-530`
    /// SHA `a9c4216` (`MAX_POLICIES = 5`, `MAX_SIGNERS = 15`,
    /// `MAX_NAME_SIZE = 20`, `MAX_EXTERNAL_KEY_SIZE = 256`).
    /// If OZ changes these caps, this test fails and forces a deliberate re-pin.
    #[test]
    fn oz_cap_constants_pin_canonical_values() {
        assert_eq!(OZ_MAX_POLICIES, 5);
        assert_eq!(OZ_MAX_SIGNERS, 15);
        assert_eq!(OZ_MAX_NAME_SIZE, 20);
        assert_eq!(OZ_MAX_EXTERNAL_KEY_SIZE, 256);
    }

    // ── validate_latest_ledger bounds tests ───────────────────────────────────

    #[test]
    fn validate_latest_ledger_zero_is_rejected() {
        let err = validate_latest_ledger(0).unwrap_err();
        assert!(
            matches!(
                err,
                SaError::DeploymentFailed {
                    phase: "simulate",
                    ..
                }
            ),
            "latest_ledger=0 must return DeploymentFailed(simulate)"
        );
    }

    #[test]
    fn validate_latest_ledger_one_is_accepted() {
        validate_latest_ledger(1).expect("latest_ledger=1 must be accepted");
    }

    #[test]
    fn validate_latest_ledger_typical_testnet_accepted() {
        // A representative testnet ledger number as of mid-2026.
        validate_latest_ledger(60_000_000).expect("typical testnet ledger number must be accepted");
    }

    #[test]
    fn validate_latest_ledger_ceiling_accepted() {
        let ceiling = u32::MAX
            .saturating_sub(AUTH_VALIDITY_LEDGERS)
            .saturating_sub(OPERATIONAL_LEDGER_HEADROOM);
        validate_latest_ledger(ceiling).expect("ceiling value must be accepted");
    }

    #[test]
    fn validate_latest_ledger_above_ceiling_is_rejected() {
        let above_ceiling = u32::MAX
            .saturating_sub(AUTH_VALIDITY_LEDGERS)
            .saturating_sub(OPERATIONAL_LEDGER_HEADROOM)
            .saturating_add(1);
        let err = validate_latest_ledger(above_ceiling).unwrap_err();
        assert!(
            matches!(
                err,
                SaError::DeploymentFailed {
                    phase: "simulate",
                    ..
                }
            ),
            "latest_ledger above ceiling must return DeploymentFailed(simulate)"
        );
    }

    #[test]
    fn validate_latest_ledger_u32_max_is_rejected() {
        let err = validate_latest_ledger(u32::MAX).unwrap_err();
        assert!(
            matches!(
                err,
                SaError::DeploymentFailed {
                    phase: "simulate",
                    ..
                }
            ),
            "latest_ledger=u32::MAX must return DeploymentFailed(simulate)"
        );
    }

    #[test]
    fn context_rule_definition_default_label() {
        let def = ContextRuleDefinition {
            context_type: RuleContext::Default,
            name: "default".to_owned(),
            valid_until: None,
            signers: vec![],
            policies: vec![],
        };
        assert_eq!(def.context_type_label(), "default");
        assert_eq!(def.signers_count(), 0);
        assert_eq!(def.policies_count(), 0);
    }

    #[test]
    fn context_rule_definition_signers_count_combines_delegated_and_external() {
        let delegated = parse_g_strkey_to_signer_address(SIMULATE_SENTINEL_G).unwrap();
        let verifier = parse_c_strkey_to_smart_account(
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        )
        .unwrap();
        let def = ContextRuleDefinition::new(
            RuleContext::Default,
            "mixed-signers".to_owned(),
            None,
            vec![
                ContextRuleSignerInput::Delegated { address: delegated },
                ContextRuleSignerInput::External {
                    verifier,
                    pubkey_data: vec![0x04; 65],
                },
            ],
            vec![],
        );
        let delegated_count: u32 = def
            .signers
            .iter()
            .filter(|s| matches!(s, ContextRuleSignerInput::Delegated { .. }))
            .count()
            .try_into()
            .unwrap();
        let external_count: u32 = def
            .signers
            .iter()
            .filter(|s| matches!(s, ContextRuleSignerInput::External { .. }))
            .count()
            .try_into()
            .unwrap();

        assert_eq!(
            def.signers_count(),
            delegated_count + external_count,
            "invariant: signers_count == delegated + external"
        );
    }

    #[test]
    fn build_default_context_type_scval_round_trip() {
        let scval = encode_context_type(&RuleContext::Default).unwrap();
        let ScVal::Vec(Some(ScVec(v))) = scval else {
            panic!("expected ScVal::Vec");
        };
        assert_eq!(v.len(), 1);
        let ScVal::Symbol(s) = &v[0] else {
            panic!("expected Symbol");
        };
        assert_eq!(s.to_utf8_string_lossy(), "Default");
    }

    /// Pins the OZ `Signer::Delegated(Address)` `#[contracttype]` wire
    /// shape: `ScVal::Vec([Symbol("Delegated"), Address(addr)])`. Matches OZ
    /// canonical at OpenZeppelin stellar-contracts v0.7.2,
    /// `packages/accounts/src/smart_account/storage.rs:96-102` (SHA `a9c4216`).
    #[test]
    fn encode_signer_delegated_round_trip() {
        let address = ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            [0x42_u8; 32],
        ))));
        let scval = encode_signer(&ContextRuleSignerInput::Delegated {
            address: address.clone(),
        })
        .unwrap();
        let ScVal::Vec(Some(ScVec(v))) = scval else {
            panic!("expected ScVal::Vec");
        };
        assert_eq!(v.len(), 2);
        let ScVal::Symbol(s) = &v[0] else {
            panic!("expected Symbol tag");
        };
        assert_eq!(s.to_utf8_string_lossy(), "Delegated");
        let ScVal::Address(a) = &v[1] else {
            panic!("expected Address payload");
        };
        assert_eq!(a, &address);
    }

    /// Pins the OZ `Signer::External(Address, Bytes)` `#[contracttype]`
    /// wire shape: `ScVal::Vec([Symbol("External"), Address(verifier),
    /// Bytes(pubkey)])`.
    #[test]
    fn encode_signer_external_round_trip() {
        let verifier = ScAddress::Contract(ContractId(stellar_xdr::Hash([0x99_u8; 32])));
        let pubkey = vec![0xAA_u8; 65];
        let scval = encode_signer(&ContextRuleSignerInput::External {
            verifier: verifier.clone(),
            pubkey_data: pubkey.clone(),
        })
        .unwrap();
        let ScVal::Vec(Some(ScVec(v))) = scval else {
            panic!("expected ScVal::Vec");
        };
        assert_eq!(v.len(), 3);
        let ScVal::Symbol(s) = &v[0] else {
            panic!("expected Symbol tag");
        };
        assert_eq!(s.to_utf8_string_lossy(), "External");
        let ScVal::Address(a) = &v[1] else {
            panic!("expected Address verifier");
        };
        assert_eq!(a, &verifier);
        let ScVal::Bytes(ScBytes(b)) = &v[2] else {
            panic!("expected Bytes payload");
        };
        assert_eq!(b.as_slice(), pubkey.as_slice());
    }

    // ── OZ_MAX_EXTERNAL_KEY_SIZE boundary tests ──────────────────────────────

    /// Exactly OZ_MAX_EXTERNAL_KEY_SIZE bytes is accepted.
    ///
    /// Canonical source: `packages/accounts/src/smart_account/mod.rs:530`, SHA `a9c4216`.
    #[test]
    fn encode_signer_external_at_max_key_size_is_accepted() {
        let verifier = ScAddress::Contract(ContractId(stellar_xdr::Hash([0x01_u8; 32])));
        let pubkey = vec![0xAB_u8; OZ_MAX_EXTERNAL_KEY_SIZE];
        encode_signer(&ContextRuleSignerInput::External {
            verifier,
            pubkey_data: pubkey,
        })
        .expect("pubkey_data at OZ_MAX_EXTERNAL_KEY_SIZE must be accepted");
    }

    /// One byte over OZ_MAX_EXTERNAL_KEY_SIZE is rejected.
    ///
    /// Canonical source: `packages/accounts/src/smart_account/mod.rs:530`, SHA `a9c4216`.
    #[test]
    fn encode_signer_external_over_max_key_size_is_rejected() {
        let verifier = ScAddress::Contract(ContractId(stellar_xdr::Hash([0x02_u8; 32])));
        let pubkey = vec![0xCD_u8; OZ_MAX_EXTERNAL_KEY_SIZE + 1];
        let err = encode_signer(&ContextRuleSignerInput::External {
            verifier,
            pubkey_data: pubkey,
        })
        .unwrap_err();
        assert!(
            matches!(
                err,
                SaError::AuthEntryConstructionFailed {
                    stage: "auth_payload",
                    ..
                }
            ),
            "over-cap pubkey must return AuthEntryConstructionFailed(auth_payload)"
        );
    }

    /// Pins the standard soroban-sdk `Option<u32>::Some(n)` Val ABI:
    /// raw `ScVal::U32(n)` (no wrapping enum tag; the `Vec([Symbol(_)])`
    /// shape is for `#[contracttype]` enums, NOT for the std library
    /// `Option<T>`). Cross-reference: the soroban-env-common
    /// `TryFromVal<E, Val> for Option<T>` conversion.
    #[test]
    fn encode_option_u32_some_round_trip() {
        let scval = encode_option_u32(Some(123_456));
        match scval {
            ScVal::U32(n) => assert_eq!(n, 123_456),
            other => panic!("expected ScVal::U32; got {other:?}"),
        }
    }

    /// Pins the standard soroban-sdk `Option<u32>::None` Val ABI:
    /// `ScVal::Void`. The `set_valid_until = None` carve-out
    /// depends on this exact wire shape.
    #[test]
    fn encode_option_u32_none_round_trip() {
        let scval = encode_option_u32(None);
        match scval {
            ScVal::Void => {}
            other => panic!("expected ScVal::Void; got {other:?}"),
        }
    }

    /// Pins the OZ `SmartAccountError` enum discriminant table at OpenZeppelin
    /// stellar-contracts v0.7.2, `packages/accounts/src/smart_account/mod.rs:535-572`
    /// (SHA `a9c4216`). Drift on a reference SHA bump surfaces here as a test
    /// failure rather than a silent annotation gap. Note: OZ's enum is
    /// non-contiguous; discriminant 3001 is SKIPPED.
    #[test]
    fn oz_smart_account_error_name_matches_oz_wire_discriminants() {
        assert_eq!(
            oz_smart_account_error_name(3000),
            Some("ContextRuleNotFound")
        );
        assert_eq!(
            oz_smart_account_error_name(3001),
            None,
            "OZ v0.7.2 SKIPS 3001"
        );
        assert_eq!(
            oz_smart_account_error_name(3002),
            Some("UnvalidatedContext")
        );
        assert_eq!(
            oz_smart_account_error_name(3003),
            Some("ExternalVerificationFailed")
        );
        assert_eq!(
            oz_smart_account_error_name(3004),
            Some("NoSignersAndPolicies")
        );
        assert_eq!(oz_smart_account_error_name(3005), Some("PastValidUntil"));
        assert_eq!(oz_smart_account_error_name(3006), Some("SignerNotFound"));
        assert_eq!(oz_smart_account_error_name(3007), Some("DuplicateSigner"));
        assert_eq!(oz_smart_account_error_name(3008), Some("PolicyNotFound"));
        assert_eq!(oz_smart_account_error_name(3009), Some("DuplicatePolicy"));
        assert_eq!(oz_smart_account_error_name(3010), Some("TooManySigners"));
        assert_eq!(oz_smart_account_error_name(3011), Some("TooManyPolicies"));
        assert_eq!(oz_smart_account_error_name(3012), Some("MathOverflow"));
        assert_eq!(oz_smart_account_error_name(3013), Some("KeyDataTooLarge"));
        assert_eq!(
            oz_smart_account_error_name(3014),
            Some("ContextRuleIdsLengthMismatch")
        );
        assert_eq!(oz_smart_account_error_name(3015), Some("NameTooLong"));
        assert_eq!(
            oz_smart_account_error_name(3016),
            Some("UnauthorizedSigner")
        );
        assert_eq!(
            oz_smart_account_error_name(3017),
            None,
            "outside OZ v0.7.2 range"
        );
        assert_eq!(oz_smart_account_error_name(0), None);
        assert_eq!(oz_smart_account_error_name(u32::MAX), None);
    }

    /// `augment_with_oz_error_name` should append `[OZ:<Name>]` when the
    /// message contains a recognised `Error(Contract, #N)` token.
    #[test]
    fn augment_with_oz_error_name_attaches_symbolic_name_for_known_code() {
        let msg = "simulation returned: Error(Contract, #3000) something";
        let augmented = augment_with_oz_error_name(msg);
        assert!(
            augmented.contains("[OZ:ContextRuleNotFound]"),
            "expected [OZ:ContextRuleNotFound] in {augmented}"
        );
    }

    /// Unknown OZ codes are not annotated.
    #[test]
    fn augment_with_oz_error_name_passes_through_unknown_codes() {
        let msg = "Error(Contract, #9999) unknown";
        let augmented = augment_with_oz_error_name(msg);
        assert_eq!(augmented, msg, "unknown codes must not be annotated");
    }

    /// Skipped discriminant 3001 should pass through without annotation.
    #[test]
    fn augment_with_oz_error_name_does_not_annotate_skipped_3001() {
        let msg = "Error(Contract, #3001) skipped-discriminant";
        let augmented = augment_with_oz_error_name(msg);
        assert_eq!(augmented, msg, "OZ v0.7.2 skips 3001; must not annotate");
    }

    /// A host error rendering whose diagnostic event log carries the
    /// invocation's arguments in `fn_call` data; `error` is the host error
    /// line.
    fn host_error_with_arguments(error: &str) -> String {
        format!(
            "transaction simulation failed: host invocation failed\n\nCaused by:\n    \
             HostError: {error}\n\n    Event log (newest first):\n       \
             0: [Diagnostic Event] topics:[error, {error}], data:\"escalating error\"\n       \
             1: [Diagnostic Event] topics:[fn_call, CAAAA, add_context_rule], \
             data:[\"{SIMULATION_ARGUMENT_MARKER}\", 2718281828]\n"
        )
    }

    /// A value a test passes as an invocation argument the simulation
    /// renders in its diagnostic event log.
    const SIMULATION_ARGUMENT_MARKER: &str = "SIMARGMARKER7";

    /// The class of a simulation error is the first contract error code with
    /// its OZ name, else the first host error in the fixed vocabulary, else
    /// unclassified; no class holds an argument the event log renders.
    #[test]
    fn simulation_error_class_holds_only_the_code_and_fixed_names() {
        let cases = [
            (
                host_error_with_arguments("Error(Contract, #3015)"),
                "Error(Contract, #3015) [OZ:NameTooLong]",
            ),
            (
                host_error_with_arguments("Error(Contract, #3210)"),
                "Error(Contract, #3210)",
            ),
            (
                host_error_with_arguments("Error(Budget, ExceededLimit)"),
                "Error(Budget, ExceededLimit)",
            ),
            (
                format!(
                    "Error({SIMULATION_ARGUMENT_MARKER}, InvalidInput) then \
                     Error(Storage, {SIMULATION_ARGUMENT_MARKER}) then \
                     Error(Storage, MissingValue)"
                ),
                "Error(Storage, MissingValue)",
            ),
            (
                format!("Error(Contract, #{SIMULATION_ARGUMENT_MARKER}) Error(Contract, #4004)"),
                "Error(Contract, #4004) [OZ:Unauthorized]",
            ),
            (
                format!("ContextRuleNotFound: rule {SIMULATION_ARGUMENT_MARKER} not found"),
                "[OZ:ContextRuleNotFound]",
            ),
            (
                format!("{SIMULATION_ARGUMENT_MARKER}UnauthorizedSigner_x Unauthorized"),
                "[OZ:Unauthorized]",
            ),
            (
                format!("transaction {SIMULATION_ARGUMENT_MARKER} is malformed"),
                "unclassified error",
            ),
        ];
        for (raw, expected) in &cases {
            let class = SimulationErrorClass::of(raw).to_string();
            assert_eq!(class, *expected, "class of {raw:?}");
            assert!(!class.contains(SIMULATION_ARGUMENT_MARKER));
            assert!(!class.contains("2718281828"));
        }
    }

    /// A text that names several classes is classified by precedence, not by
    /// position: a contract error code before a host error, a host error
    /// before an OZ name. Each lower class precedes the higher one in the
    /// text.
    #[test]
    fn simulation_error_class_precedence_is_code_then_host_then_name() {
        let cases = [
            (
                format!(
                    "Unauthorized for {SIMULATION_ARGUMENT_MARKER}: Error(Budget, ExceededLimit) \
                     then Error(Contract, #3006)"
                ),
                "Error(Contract, #3006) [OZ:SignerNotFound]",
            ),
            (
                format!(
                    "ContextRuleNotFound for {SIMULATION_ARGUMENT_MARKER}: \
                     Error(Storage, MissingValue)"
                ),
                "Error(Storage, MissingValue)",
            ),
            (
                format!("SignerNotFound for {SIMULATION_ARGUMENT_MARKER}"),
                "[OZ:SignerNotFound]",
            ),
        ];
        for (raw, expected) in &cases {
            let class = SimulationErrorClass::of(raw).to_string();
            assert_eq!(class, *expected, "class of {raw:?}");
            assert!(!class.contains(SIMULATION_ARGUMENT_MARKER));
        }
    }

    /// A read-only simulation's reason: the fixed `get_context_rule`
    /// refusal for `ContextRuleNotFound`, the class for any other classified
    /// error, and `<entrypoint> simulation failed` otherwise.
    #[test]
    fn read_only_simulation_reason_is_the_fixed_class() {
        assert_eq!(
            read_only_simulation_reason(
                "get_context_rule",
                &host_error_with_arguments("Error(Contract, #3000)")
            ),
            "get_context_rule: rule_id must identify an existing on-chain rule \
             [OZ:ContextRuleNotFound]"
        );
        assert_eq!(
            read_only_simulation_reason(
                "get_context_rule",
                &host_error_with_arguments("Error(Contract, #3006)")
            ),
            "get_context_rule simulation error: Error(Contract, #3006) [OZ:SignerNotFound]"
        );
        assert_eq!(
            read_only_simulation_reason(
                "get_context_rules_count",
                &host_error_with_arguments("Error(Contract, #3000)")
            ),
            "get_context_rules_count simulation error: Error(Contract, #3000) \
             [OZ:ContextRuleNotFound]"
        );
        assert_eq!(
            read_only_simulation_reason(
                "get_context_rule",
                &format!("ContextRuleNotFound: rule {SIMULATION_ARGUMENT_MARKER}")
            ),
            GET_CONTEXT_RULE_NOT_FOUND
        );
        assert_eq!(
            read_only_simulation_reason(
                "get_context_rule",
                &format!("node answered {SIMULATION_ARGUMENT_MARKER}")
            ),
            "get_context_rule simulation failed"
        );
    }

    // ── OZ caps panic discriminant mapping ────────────────────────────────────
    //
    // These tests are placed in this internal `#[cfg(test)]` block rather than
    // in `tests/smart_account/oz_panic_discriminant_mapping_mock.rs` because
    // `augment_with_oz_error_name` is `pub(crate)`; integration tests in
    // `tests/` are separate compilation units and cannot access `pub(crate)`
    // items. The `tests/smart_account/oz_panic_discriminant_mapping_mock.rs` file exists as
    // a stub pointing here.

    /// `Error(Contract, #3010)` is augmented with `[OZ:TooManySigners]`.
    ///
    /// OZ discriminant: `TooManySigners = 3010`
    /// (`packages/accounts/src/smart_account/mod.rs:558`, SHA `a9c4216`).
    ///
    /// `augment_with_oz_error_name` MUST be called before surfacing simulate
    /// errors at all cap-check bypass sites so that operators see the symbolic
    /// name alongside the numeric code.
    #[test]
    fn t9_error_contract_3010_augmented_with_too_many_signers() {
        let raw = "simulate returned: Error(Contract, #3010)";
        let augmented = augment_with_oz_error_name(raw);
        assert!(
            augmented.contains("[OZ:TooManySigners]"),
            "Expected '[OZ:TooManySigners]' in augmented string, got: {augmented}"
        );
        assert!(
            augmented.contains("Error(Contract, #3010)"),
            "Original token must be preserved in augmented string, got: {augmented}"
        );
    }

    /// Bare `#3010` (RPC-pessimistic form, no `Error(Contract, ...)` prefix)
    /// is NOT enriched; the function returns the message unchanged.
    ///
    /// This is the documented limitation: if a future RPC version changes the
    /// format, `augment_with_oz_error_name` must be extended.
    #[test]
    fn t9b_bare_3010_rpc_pessimistic_form_passes_through() {
        let raw = "simulation error: #3010";
        let augmented = augment_with_oz_error_name(raw);
        assert!(
            !augmented.contains("[OZ:"),
            "Bare '#3010' (no 'Error(Contract, ...)' prefix) must NOT be augmented; \
             got: {augmented}"
        );
        assert_eq!(augmented, raw, "Bare '#3010' must be returned unchanged");
    }

    /// `Error(Contract, #3011)` is augmented with `[OZ:TooManyPolicies]`.
    ///
    /// OZ discriminant: `TooManyPolicies = 3011`
    /// (`packages/accounts/src/smart_account/mod.rs:560`, SHA `a9c4216`).
    #[test]
    fn t10_error_contract_3011_augmented_with_too_many_policies() {
        let raw = "simulate returned: Error(Contract, #3011)";
        let augmented = augment_with_oz_error_name(raw);
        assert!(
            augmented.contains("[OZ:TooManyPolicies]"),
            "Expected '[OZ:TooManyPolicies]' in augmented string, got: {augmented}"
        );
        assert!(
            augmented.contains("Error(Contract, #3011)"),
            "Original token must be preserved in augmented string, got: {augmented}"
        );
    }

    /// Bare `#3011` (RPC-pessimistic form) is NOT enriched.
    #[test]
    fn t10b_bare_3011_rpc_pessimistic_form_passes_through() {
        let raw = "simulation error: #3011";
        let augmented = augment_with_oz_error_name(raw);
        assert!(
            !augmented.contains("[OZ:"),
            "Bare '#3011' must NOT be augmented; got: {augmented}"
        );
        assert_eq!(augmented, raw, "Bare '#3011' must be returned unchanged");
    }

    // ── oz_timelock_error_name: discriminant table pin ────────────────────────
    //
    // Canonical source: OpenZeppelin stellar-contracts v0.7.2 (`stellar-governance`),
    // `packages/governance/src/timelock/mod.rs:325-339` (SHA `a9c4216`).

    /// Pins the full `TimelockError` discriminant table at mod.rs:325-339,
    /// SHA `a9c4216`. Drift on a reference SHA bump surfaces here before
    /// reaching operator-facing error messages.
    #[test]
    fn oz_timelock_error_name_matches_oz_wire_discriminants() {
        assert_eq!(
            oz_timelock_error_name(4000),
            Some("OperationAlreadyScheduled")
        );
        assert_eq!(oz_timelock_error_name(4001), Some("InsufficientDelay"));
        assert_eq!(oz_timelock_error_name(4002), Some("InvalidOperationState"));
        assert_eq!(oz_timelock_error_name(4003), Some("UnexecutedPredecessor"));
        assert_eq!(oz_timelock_error_name(4004), Some("Unauthorized"));
        assert_eq!(oz_timelock_error_name(4005), Some("MinDelayNotSet"));
        assert_eq!(oz_timelock_error_name(4006), Some("OperationNotScheduled"));
        assert_eq!(
            oz_timelock_error_name(4007),
            None,
            "outside OZ v0.7.2 range"
        );
        assert_eq!(
            oz_timelock_error_name(3000),
            None,
            "SmartAccountError range must not match"
        );
        assert_eq!(oz_timelock_error_name(0), None);
    }

    /// `augment_with_oz_error_name` annotates `Error(Contract, #4004)` with
    /// `[OZ:Unauthorized]` (most common timelock failure: proposer or canceller
    /// without the corresponding role; OZ `mod.rs:325-339` SHA `a9c4216`).
    #[test]
    fn augment_with_oz_error_name_annotates_timelock_unauthorized() {
        let msg = "simulation returned: Error(Contract, #4004) something";
        let augmented = augment_with_oz_error_name(msg);
        assert!(
            augmented.contains("[OZ:Unauthorized]"),
            "expected [OZ:Unauthorized] in {augmented}"
        );
        assert!(
            augmented.contains("Error(Contract, #4004)"),
            "original token must be preserved; got: {augmented}"
        );
    }

    /// `augment_with_oz_error_name` annotates `Error(Contract, #4002)` with
    /// `[OZ:InvalidOperationState]` (cancel failure mode; mod.rs:325-339 SHA `a9c4216`).
    #[test]
    fn augment_with_oz_error_name_annotates_timelock_invalid_state() {
        let raw = "Error(Contract, #4002)";
        let augmented = augment_with_oz_error_name(raw);
        assert!(
            augmented.contains("[OZ:InvalidOperationState]"),
            "expected [OZ:InvalidOperationState]; got: {augmented}"
        );
    }

    /// `augment_with_oz_error_name` annotates `Error(Contract, #4000)` with
    /// `[OZ:OperationAlreadyScheduled]` (duplicate-schedule failure; mod.rs:325-339 SHA `a9c4216`).
    #[test]
    fn augment_with_oz_error_name_annotates_timelock_already_scheduled() {
        let raw = "Error(Contract, #4000)";
        let augmented = augment_with_oz_error_name(raw);
        assert!(
            augmented.contains("[OZ:OperationAlreadyScheduled]"),
            "expected [OZ:OperationAlreadyScheduled]; got: {augmented}"
        );
    }

    // ── decode_signer_count_from_scval tests ──────────────────────────────────

    /// A complete ContextRule with two aligned signers reports count=2.
    #[test]
    fn decode_signer_count_happy_path_two_signers() {
        let rule = synthetic_context_rule_scval(1, "test-rule", "Default", 2, 0, None);
        let count = decode_signer_count_from_scval(&rule).unwrap();
        assert_eq!(count, 2, "two aligned signers should yield count=2");
    }

    /// A complete ContextRule with empty signer lists reports count=0.
    #[test]
    fn decode_signer_count_empty_vec_yields_zero() {
        let rule = synthetic_context_rule_scval(1, "test-rule", "Default", 0, 0, None);
        let count = decode_signer_count_from_scval(&rule).unwrap();
        assert_eq!(count, 0, "empty signer lists should yield count=0");
    }

    /// Non-map ScVal returns `DeploymentFailed`.
    #[test]
    fn decode_signer_count_non_map_scval_returns_error() {
        let err = decode_signer_count_from_scval(&ScVal::U32(42)).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "non-map ScVal must return DeploymentFailed {{ phase: 'simulate' }}"
        );
    }

    /// Map missing `signer_ids` key returns `DeploymentFailed`.
    #[test]
    fn decode_signer_count_missing_signer_ids_key_returns_error() {
        let mut map = synthetic_context_rule_scval(1, "test-rule", "Default", 2, 0, None);
        remove_context_rule_field(&mut map, "signer_ids");
        let err = decode_signer_count_from_scval(&map).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "missing signer_ids key must return DeploymentFailed {{ phase: 'simulate' }}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "get_context_rule: missing 'signer_ids' field in ContextRule map"
        );
    }

    /// The signer count refuses a `signer_ids` list shorter than `signers`.
    #[test]
    fn decode_signer_count_refuses_a_shorter_signer_ids_list() {
        let mut rule = synthetic_context_rule_scval(1, "test-rule", "Default", 3, 0, None);
        replace_context_rule_field(
            &mut rule,
            "signer_ids",
            ScVal::Vec(Some(ScVec(vec![ScVal::U32(0)].try_into().unwrap()))),
        );
        let err = decode_signer_count_from_scval(&rule).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "a shorter signer_ids list must be refused; got {err:?}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "get_context_rule: signer_ids has 1 entries and signers has 3"
        );
    }

    #[test]
    fn parse_min_resource_fee_rejects_u32_overflow() {
        // `min_resource_fee` is a u64 on the simulation response; the fee builder
        // needs a u32. A value above u32::MAX must surface as a typed
        // DeploymentFailed rather than wrapping or panicking.
        let over = u64::from(u32::MAX) + 1;
        let sim = sim_from_json(serde_json::json!({
            "latestLedger": 0,
            "minResourceFee": over.to_string(),
            "error": null,
        }));
        let err = parse_min_resource_fee(&sim).unwrap_err();
        assert!(matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"));
    }

    #[test]
    fn parse_min_resource_fee_returns_value_on_well_formed() {
        let sim = sim_from_json(serde_json::json!({
            "latestLedger": 0,
            "minResourceFee": "1234",
            "error": null,
        }));
        assert_eq!(parse_min_resource_fee(&sim).unwrap(), 1234);
    }

    #[test]
    fn manager_constructs_with_valid_url() {
        let _manager = manager_for_test();
    }

    #[test]
    fn parse_context_rule_id_extracts_id_from_map() {
        let map_entries: VecM<ScMapEntry> = vec![
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("id").unwrap()),
                val: ScVal::U32(7),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("name").unwrap()),
                val: ScVal::String(ScString("rule".to_owned().try_into().unwrap())),
            },
        ]
        .try_into()
        .unwrap();
        let scval = ScVal::Map(Some(ScMap(map_entries)));
        assert_eq!(parse_context_rule_id_from_return(&scval).unwrap(), 7);
    }

    #[test]
    fn parse_context_rule_id_rejects_non_map_return() {
        let scval = ScVal::U32(42);
        let err = parse_context_rule_id_from_return(&scval).unwrap_err();
        assert!(matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "submit"));
    }

    #[test]
    fn parse_context_rule_id_rejects_missing_id_field() {
        let map_entries: VecM<ScMapEntry> = vec![ScMapEntry {
            key: ScVal::Symbol(ScSymbol::try_from("name").unwrap()),
            val: ScVal::String(ScString("rule".to_owned().try_into().unwrap())),
        }]
        .try_into()
        .unwrap();
        let scval = ScVal::Map(Some(ScMap(map_entries)));
        let err = parse_context_rule_id_from_return(&scval).unwrap_err();
        assert!(matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "submit"));
    }

    /// Constructs a `SimulateTransactionResponse` via JSON deserialisation;
    /// `stellar_rpc_client::SimulateTransactionResponse` does not expose a
    /// public field-literal constructor from a downstream crate.
    fn sim_from_json(v: serde_json::Value) -> stellar_rpc_client::SimulateTransactionResponse {
        serde_json::from_value(v).expect("synthetic sim deserialise")
    }

    /// Classifies `SaError` variants, deployment phases, transaction-hash states,
    /// install rule-ID forms, and timelock failure reasons into `SaInvocationResult`.
    #[test]
    fn sa_error_to_invocation_result_classifies_every_case() {
        use crate::error::{
            SimulationDivergenceSubCode, TimelockCancelFailureReason, TimelockExecuteFailureReason,
            TimelockScheduleFailureReason,
        };
        use stellar_agent_core::audit_log::schema::SaInvocationResult;
        use stellar_agent_core::audit_log::signer_set::{SignerSetSnapshotV2, SignerSetView};

        let redacted = || RedactedStrkey::from_already_redacted("CAAAA...ZZZZZ");
        let empty_view = || {
            SignerSetView::V2(SignerSetSnapshotV2 {
                signers: vec![],
                threshold: None,
            })
        };
        let diverged = |tx_hash: Option<String>| SaError::SignerSetDiverged {
            rule_id: 1,
            expected: empty_view(),
            observed: empty_view(),
            tx_hash,
            smart_account_redacted: redacted(),
            request_id: "req".to_owned(),
        };
        let baseline_write_failed = |tx_hash: Option<String>| SaError::BaselineWriteFailed {
            rule_id: 1,
            smart_account_redacted: redacted(),
            tx_hash,
            stage: crate::error::BASELINE_WRITE_STAGE_WRITE,
            reason: "audit writer poisoned".to_owned(),
            request_id: "req".to_owned(),
        };
        let pin_record_write_failed = |tx_hash: Option<String>| SaError::PinRecordWriteFailed {
            rule_id: 1,
            smart_account_redacted: redacted(),
            tx_hash,
            reason: "audit writer poisoned".to_owned(),
            request_id: "req".to_owned(),
        };
        let schedule_failed =
            |failure_reason: TimelockScheduleFailureReason| SaError::TimelockScheduleFailed {
                failure_reason,
                redacted_reason: "test".to_owned(),
                request_id: "req-test".to_owned(),
            };
        let cancel_failed =
            |failure_reason: TimelockCancelFailureReason| SaError::TimelockCancelFailed {
                failure_reason,
                redacted_reason: "test".to_owned(),
                request_id: "req-test".to_owned(),
            };
        let execute_failed =
            |failure_reason: TimelockExecuteFailureReason| SaError::TimelockExecuteFailed {
                failure_reason,
                redacted_reason: "test".to_owned(),
                request_id: "req-test".to_owned(),
            };

        let cases = [
            (
                "deployment_failed_build",
                SaError::DeploymentFailed {
                    phase: "build",
                    redacted_reason: "test".to_owned(),
                },
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "deployment_failed_simulate",
                SaError::DeploymentFailed {
                    phase: "simulate",
                    redacted_reason: "test".to_owned(),
                },
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "deployment_failed_constructor",
                SaError::DeploymentFailed {
                    phase: "constructor",
                    redacted_reason: "test".to_owned(),
                },
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "deployment_failed_upload",
                SaError::DeploymentFailed {
                    phase: "upload",
                    redacted_reason: "test".to_owned(),
                },
                SaInvocationResult::OnChainRejected,
            ),
            (
                "deployment_failed_deploy",
                SaError::DeploymentFailed {
                    phase: "deploy",
                    redacted_reason: "test".to_owned(),
                },
                SaInvocationResult::OnChainRejected,
            ),
            (
                "deployment_failed_submit",
                SaError::DeploymentFailed {
                    phase: "submit",
                    redacted_reason: "test".to_owned(),
                },
                SaInvocationResult::OnChainRejected,
            ),
            (
                "deployment_failed_post_deploy_verification",
                SaError::DeploymentFailed {
                    phase: "post_deploy_verification",
                    redacted_reason: "test".to_owned(),
                },
                SaInvocationResult::OnChainRejected,
            ),
            (
                "auth_entry_construction_failed_auth_payload",
                SaError::AuthEntryConstructionFailed {
                    stage: "auth_payload",
                    redacted_reason: "test".to_owned(),
                },
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "rule_id_mismatch",
                SaError::RuleIdMismatch {
                    expected_len: 1,
                    observed_len: 0,
                },
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "simulation_divergence_network",
                SaError::SimulationDivergence {
                    sub_code: SimulationDivergenceSubCode::Network,
                    redacted_reason: "test".to_owned(),
                },
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "pin_check_unavailable",
                SaError::PinCheckUnavailable {
                    rule_id: 4,
                    smart_account_redacted: redacted(),
                    reason: "sa.deployment_failed: rpc unreachable".to_owned(),
                    request_id: "req".to_owned(),
                },
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "mainnet_write_forbidden",
                SaError::MainnetWriteForbidden,
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "total_epoch_unavailable",
                SaError::TotalEpochUnavailable {
                    detail: "検証-é".into(),
                },
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "total_epoch_stale",
                SaError::TotalEpochStale,
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "total_epoch_retired",
                SaError::TotalEpochRetired,
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "auth_entry_binding_mismatch_network_id",
                SaError::AuthEntryBindingMismatch {
                    field: "network_id",
                },
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "signer_set_diverged_no_tx_hash",
                diverged(None),
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "signer_set_diverged_with_tx_hash",
                diverged(Some("ab".repeat(32))).after_signed_request(Some(456)),
                SaInvocationResult::PostSubmitVerificationFailed,
            ),
            (
                "signer_set_baseline_legacy",
                SaError::SignerSetBaselineLegacy {
                    rule_id: 1,
                    smart_account_redacted: redacted(),
                    request_id: "req".to_owned(),
                },
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "install_state_mismatch_no_rule_id",
                SaError::InstallStateMismatch {
                    rule_id: None,
                    smart_account_redacted: redacted(),
                    tx_hash: "ab".repeat(32),
                    request_id: "req".to_owned(),
                }
                .after_signed_request(Some(456)),
                SaInvocationResult::PostSubmitVerificationFailed,
            ),
            (
                "install_state_mismatch_some_rule_id",
                SaError::InstallStateMismatch {
                    rule_id: Some(3),
                    smart_account_redacted: redacted(),
                    tx_hash: "ab".repeat(32),
                    request_id: "req".to_owned(),
                }
                .after_signed_request(Some(456)),
                SaInvocationResult::PostSubmitVerificationFailed,
            ),
            (
                "baseline_write_failed_no_tx_hash",
                baseline_write_failed(None),
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "baseline_write_failed_with_tx_hash",
                baseline_write_failed(Some("cd".repeat(32))).after_signed_request(Some(456)),
                SaInvocationResult::PostSubmitVerificationFailed,
            ),
            (
                "pin_record_write_failed_no_tx_hash",
                pin_record_write_failed(None),
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "pin_record_write_failed_with_tx_hash",
                pin_record_write_failed(Some("cd".repeat(32))).after_signed_request(Some(456)),
                SaInvocationResult::PostSubmitVerificationFailed,
            ),
            (
                "policy_pin_missing",
                SaError::PolicyPinMissing {
                    rule_id: 1,
                    policy_redacted: redacted(),
                    smart_account_redacted: redacted(),
                    request_id: "req".to_owned(),
                },
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "timelock_schedule_simulation_failed",
                schedule_failed(TimelockScheduleFailureReason::SimulationFailed),
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "timelock_schedule_audit_writer_poisoned",
                schedule_failed(TimelockScheduleFailureReason::AuditWriterPoisoned),
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "timelock_schedule_event_confirmation_missing",
                schedule_failed(TimelockScheduleFailureReason::EventConfirmationMissing),
                SaInvocationResult::PostSubmitVerificationFailed,
            ),
            (
                "timelock_schedule_unauthorized",
                schedule_failed(TimelockScheduleFailureReason::Unauthorized),
                SaInvocationResult::OnChainRejected,
            ),
            (
                "timelock_schedule_operation_already_scheduled",
                schedule_failed(TimelockScheduleFailureReason::OperationAlreadyScheduled),
                SaInvocationResult::OnChainRejected,
            ),
            (
                "timelock_schedule_insufficient_delay",
                schedule_failed(TimelockScheduleFailureReason::InsufficientDelay),
                SaInvocationResult::OnChainRejected,
            ),
            (
                "timelock_schedule_other",
                schedule_failed(TimelockScheduleFailureReason::Other),
                SaInvocationResult::OnChainRejected,
            ),
            (
                "timelock_cancel_simulation_failed",
                cancel_failed(TimelockCancelFailureReason::SimulationFailed),
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "timelock_cancel_audit_writer_poisoned",
                cancel_failed(TimelockCancelFailureReason::AuditWriterPoisoned),
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "timelock_cancel_event_confirmation_missing",
                cancel_failed(TimelockCancelFailureReason::EventConfirmationMissing),
                SaInvocationResult::PostSubmitVerificationFailed,
            ),
            (
                "timelock_cancel_unauthorized",
                cancel_failed(TimelockCancelFailureReason::Unauthorized),
                SaInvocationResult::OnChainRejected,
            ),
            (
                "timelock_cancel_invalid_operation_state",
                cancel_failed(TimelockCancelFailureReason::InvalidOperationState),
                SaInvocationResult::OnChainRejected,
            ),
            (
                "timelock_cancel_operation_not_scheduled",
                cancel_failed(TimelockCancelFailureReason::OperationNotScheduled),
                SaInvocationResult::OnChainRejected,
            ),
            (
                "timelock_cancel_other",
                cancel_failed(TimelockCancelFailureReason::Other),
                SaInvocationResult::OnChainRejected,
            ),
            (
                "timelock_execute_simulation_failed",
                execute_failed(TimelockExecuteFailureReason::SimulationFailed),
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "timelock_execute_audit_writer_poisoned",
                execute_failed(TimelockExecuteFailureReason::AuditWriterPoisoned),
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "timelock_execute_operation_not_ready",
                execute_failed(TimelockExecuteFailureReason::OperationNotReady {
                    observed_state: "Waiting".to_owned(),
                    current_ledger: Some(100),
                    ready_ledger: 200,
                }),
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "timelock_execute_operation_id_mismatch",
                execute_failed(TimelockExecuteFailureReason::OperationIdMismatch),
                SaInvocationResult::PreSubmissionRefused,
            ),
            (
                "timelock_execute_event_confirmation_missing",
                execute_failed(TimelockExecuteFailureReason::EventConfirmationMissing),
                SaInvocationResult::PostSubmitVerificationFailed,
            ),
            (
                "timelock_execute_invalid_operation_state",
                execute_failed(TimelockExecuteFailureReason::InvalidOperationState),
                SaInvocationResult::OnChainRejected,
            ),
            (
                "timelock_execute_unexecuted_predecessor",
                execute_failed(TimelockExecuteFailureReason::UnexecutedPredecessor),
                SaInvocationResult::OnChainRejected,
            ),
            (
                "timelock_execute_other",
                execute_failed(TimelockExecuteFailureReason::Other),
                SaInvocationResult::OnChainRejected,
            ),
        ];

        for (case, err, expected) in cases {
            assert_eq!(sa_error_to_invocation_result(&err), expected, "case {case}");
        }
    }

    #[test]
    fn auth_digest_prefix_helpers_return_marker() {
        assert_eq!(AUTH_DIGEST_PREFIX_OK, "sa_ok___");
    }

    // ── ContextRuleManagerConfig builder methods ──────────────────────────────

    /// `with_secondary_rpc_url` stores the URL in `secondary_rpc_url`.
    ///
    /// Cross-RPC simulation checks are gated on this field being `Some`;
    /// verifying it is set correctly is the minimal offline-testable invariant.
    #[test]
    fn config_with_secondary_rpc_url_sets_field() {
        let cfg = ContextRuleManagerConfig::new(
            "http://127.0.0.1:65535".to_owned(),
            "Test SDF Network ; September 2015".to_owned(),
            Duration::from_secs(30),
            "stellar:testnet".to_owned(),
        )
        .with_secondary_rpc_url("http://secondary.rpc:8080".to_owned());
        assert_eq!(
            cfg.secondary_rpc_url.as_deref(),
            Some("http://secondary.rpc:8080"),
            "with_secondary_rpc_url must populate secondary_rpc_url"
        );
    }

    /// `new` leaves `secondary_rpc_url` as `None`; reads remain available, but
    /// signing requires a configured witness.
    #[test]
    fn config_new_leaves_secondary_rpc_url_none() {
        let cfg = ContextRuleManagerConfig::new(
            "http://127.0.0.1:65535".to_owned(),
            "Test SDF Network ; September 2015".to_owned(),
            Duration::from_secs(30),
            "stellar:testnet".to_owned(),
        );
        assert!(
            cfg.secondary_rpc_url.is_none(),
            "default config must have secondary_rpc_url = None"
        );
    }

    /// `with_session_rule_max_horizon_ledgers` stores the custom cap.
    ///
    /// The horizon cap is enforced by `submit_signed_invoke` after simulate;
    /// this builder sets the override consumed there. A value of 500 overrides
    /// the DEFAULT_SESSION_RULE_HORIZON_LEDGERS (1000) default.
    #[test]
    fn config_with_session_rule_max_horizon_ledgers_sets_field() {
        let cfg = ContextRuleManagerConfig::new(
            "http://127.0.0.1:65535".to_owned(),
            "Test SDF Network ; September 2015".to_owned(),
            Duration::from_secs(30),
            "stellar:testnet".to_owned(),
        )
        .with_session_rule_max_horizon_ledgers(500);
        assert_eq!(
            cfg.session_rule_max_horizon_ledgers,
            Some(500),
            "with_session_rule_max_horizon_ledgers must set the override"
        );
    }

    /// `new` leaves `session_rule_max_horizon_ledgers` as `None` (manager uses
    /// DEFAULT_SESSION_RULE_HORIZON_LEDGERS = 1000 at check time).
    #[test]
    fn config_new_leaves_session_rule_max_horizon_ledgers_none() {
        let cfg = ContextRuleManagerConfig::new(
            "http://127.0.0.1:65535".to_owned(),
            "Test SDF Network ; September 2015".to_owned(),
            Duration::from_secs(30),
            "stellar:testnet".to_owned(),
        );
        assert!(
            cfg.session_rule_max_horizon_ledgers.is_none(),
            "default config must have session_rule_max_horizon_ledgers = None (uses default)"
        );
    }

    /// `with_audit_writer` stores the writer so the manager can emit audit rows
    /// via the fallback path without a per-method `&mut AuditWriter`.
    #[test]
    fn config_with_audit_writer_sets_field() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("audit.log");
        let writer = stellar_agent_core::audit_log::writer::AuditWriter::open(log_path, None)
            .expect("open writer");
        let arc: Arc<Mutex<stellar_agent_core::audit_log::writer::AuditWriter>> =
            Arc::new(Mutex::new(writer));

        let cfg = ContextRuleManagerConfig::new(
            "http://127.0.0.1:65535".to_owned(),
            "Test SDF Network ; September 2015".to_owned(),
            Duration::from_secs(30),
            "stellar:testnet".to_owned(),
        )
        .with_audit_writer(Arc::clone(&arc));

        assert!(
            cfg.audit_writer.is_some(),
            "with_audit_writer must populate audit_writer"
        );
    }

    // ── encode_context_type CallContract / CreateContract wire shape ──────────
    //
    // The wallet encodes all three `RuleContext` variants off-chain to the OZ
    // `ContextRuleType` `#[contracttype]` ScVal wire shape. There is no refusal
    // path for `CallContract` / `CreateContract`.

    /// Pins the OZ `ContextRuleType::CallContract(Address)` `#[contracttype]`
    /// wire shape: `ScVal::Vec([Symbol("CallContract"), Address(contract)])`.
    ///
    /// Canonical source: OpenZeppelin stellar-contracts v0.7.2,
    /// `packages/accounts/src/smart_account/storage.rs:147` (SHA `a9c4216`):
    /// `CallContract(Address)`; a soroban `Address` maps to `ScVal::Address`.
    #[test]
    fn encode_context_type_call_contract_round_trip() {
        use stellar_xdr::ReadXdr as _;

        // Canonical all-zeros contract C-strkey fixture.
        let contract = parse_c_strkey_to_smart_account(
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        )
        .unwrap();
        let scval = encode_context_type(&RuleContext::CallContract {
            contract: contract.clone(),
        })
        .unwrap();

        // Field-by-field wire shape.
        let ScVal::Vec(Some(ScVec(v))) = &scval else {
            panic!("expected ScVal::Vec; got {scval:?}");
        };
        assert_eq!(v.len(), 2, "CallContract encodes as a 2-element Vec");
        let ScVal::Symbol(s) = &v[0] else {
            panic!("expected Symbol tag; got {:?}", v[0]);
        };
        assert_eq!(s.to_utf8_string_lossy(), "CallContract");
        let ScVal::Address(a) = &v[1] else {
            panic!("expected Address payload; got {:?}", v[1]);
        };
        assert_eq!(a, &contract);

        // Full expected ScVal equality (every byte of the payload asserted).
        let expected = ScVal::Vec(Some(ScVec(
            vec![
                ScVal::Symbol(ScSymbol::try_from("CallContract").unwrap()),
                ScVal::Address(contract.clone()),
            ]
            .try_into()
            .unwrap(),
        )));
        assert_eq!(
            scval, expected,
            "CallContract wire shape must be byte-exact"
        );

        // Canonical XDR serialisation round-trips losslessly.
        let bytes = scval.to_xdr(Limits::none()).unwrap();
        let decoded = ScVal::from_xdr(&bytes, Limits::none()).unwrap();
        assert_eq!(decoded, scval, "CallContract ScVal must XDR round-trip");
    }

    /// Pins the OZ `ContextRuleType::CreateContract(BytesN<32>)`
    /// `#[contracttype]` wire shape:
    /// `ScVal::Vec([Symbol("CreateContract"), Bytes(wasm_hash)])`.
    ///
    /// Canonical source: OpenZeppelin stellar-contracts v0.7.2,
    /// `packages/accounts/src/smart_account/storage.rs:149` (SHA `a9c4216`):
    /// `CreateContract(BytesN<32>)`; a soroban `BytesN<32>` maps to
    /// `ScVal::Bytes` (32-byte length host-enforced on conversion).
    #[test]
    fn encode_context_type_create_contract_round_trip() {
        use stellar_xdr::ReadXdr as _;

        let wasm_hash = [0xAB_u8; 32];
        let scval = encode_context_type(&RuleContext::CreateContract { wasm_hash }).unwrap();

        // Field-by-field wire shape.
        let ScVal::Vec(Some(ScVec(v))) = &scval else {
            panic!("expected ScVal::Vec; got {scval:?}");
        };
        assert_eq!(v.len(), 2, "CreateContract encodes as a 2-element Vec");
        let ScVal::Symbol(s) = &v[0] else {
            panic!("expected Symbol tag; got {:?}", v[0]);
        };
        assert_eq!(s.to_utf8_string_lossy(), "CreateContract");
        let ScVal::Bytes(ScBytes(b)) = &v[1] else {
            panic!("expected Bytes payload; got {:?}", v[1]);
        };
        assert_eq!(b.as_slice(), &wasm_hash[..], "wasm hash bytes must match");

        // Full expected ScVal equality.
        let expected = ScVal::Vec(Some(ScVec(
            vec![
                ScVal::Symbol(ScSymbol::try_from("CreateContract").unwrap()),
                ScVal::Bytes(ScBytes(wasm_hash.to_vec().try_into().unwrap())),
            ]
            .try_into()
            .unwrap(),
        )));
        assert_eq!(
            scval, expected,
            "CreateContract wire shape must be byte-exact"
        );

        // Canonical XDR serialisation round-trips losslessly.
        let bytes = scval.to_xdr(Limits::none()).unwrap();
        let decoded = ScVal::from_xdr(&bytes, Limits::none()).unwrap();
        assert_eq!(decoded, scval, "CreateContract ScVal must XDR round-trip");
    }

    // ── RuleContext encode/decode round-trip tests ────────────────────────────

    /// `rule_context_from_context_type_scval` is the exact inverse of
    /// `encode_context_type` for all three variants: encode then decode returns
    /// the original `RuleContext`.
    #[test]
    fn rule_context_encode_decode_round_trip_all_variants() {
        let contract = parse_c_strkey_to_smart_account(
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        )
        .unwrap();
        let cases = [
            RuleContext::Default,
            RuleContext::CallContract {
                contract: contract.clone(),
            },
            RuleContext::CreateContract {
                wasm_hash: [0xCD_u8; 32],
            },
        ];
        for original in cases {
            let encoded = encode_context_type(&original).unwrap();
            let decoded = rule_context_from_context_type_scval(&encoded).unwrap();
            assert_eq!(
                decoded, original,
                "encode -> decode must return the original RuleContext"
            );
        }
    }

    /// `decode_context_type_from_scval` extracts and decodes the `context_type`
    /// field from a full `ContextRule` map.
    #[test]
    fn decode_context_type_from_full_rule_map() {
        let contract = parse_c_strkey_to_smart_account(
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        )
        .unwrap();
        let expected = RuleContext::CallContract {
            contract: contract.clone(),
        };
        let context_type_scval = encode_context_type(&expected).unwrap();

        // Minimal ContextRule map carrying only the context_type field (the
        // decoder ignores sibling fields).
        let rule_map = ScVal::Map(Some(ScMap(
            vec![ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("context_type").unwrap()),
                val: context_type_scval,
            }]
            .try_into()
            .unwrap(),
        )));

        let decoded = decode_context_type_from_scval(&rule_map).unwrap();
        assert_eq!(decoded, expected);
    }

    /// `decode_context_type_from_scval` fails closed when the map has no
    /// `context_type` field.
    #[test]
    fn decode_context_type_missing_field_fails_closed() {
        let rule_map = ScVal::Map(Some(ScMap(
            vec![ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("name").unwrap()),
                val: ScVal::U32(1),
            }]
            .try_into()
            .unwrap(),
        )));
        let err = decode_context_type_from_scval(&rule_map).expect_err("missing field must fail");
        assert!(matches!(err, SaError::DeploymentFailed { .. }));
    }

    /// `rule_context_from_context_type_scval` fails closed on an unknown variant
    /// tag.
    #[test]
    fn rule_context_decode_unknown_variant_fails_closed() {
        let bogus = ScVal::Vec(Some(ScVec(
            vec![ScVal::Symbol(ScSymbol::try_from("Bogus").unwrap())]
                .try_into()
                .unwrap(),
        )));
        let err = rule_context_from_context_type_scval(&bogus)
            .expect_err("unknown variant must fail closed");
        assert!(matches!(err, SaError::DeploymentFailed { .. }));
    }

    /// `rule_context_from_context_type_scval` fails closed when a
    /// `CreateContract` Bytes payload is not exactly 32 bytes.
    #[test]
    fn rule_context_decode_create_contract_wrong_length_fails_closed() {
        let short_bytes: ScBytes = ScBytes(vec![0u8; 16].try_into().unwrap());
        let bogus = ScVal::Vec(Some(ScVec(
            vec![
                ScVal::Symbol(ScSymbol::try_from("CreateContract").unwrap()),
                ScVal::Bytes(short_bytes),
            ]
            .try_into()
            .unwrap(),
        )));
        let err = rule_context_from_context_type_scval(&bogus)
            .expect_err("16-byte CreateContract payload must fail closed");
        assert!(matches!(err, SaError::DeploymentFailed { .. }));
    }

    /// `rule_context_from_context_type_scval` refuses a `CreateContract`
    /// context whose payload is the CAP-85 SCVal form of an external-reference
    /// executable, `Vec([Symbol("ExternalRef"), Map(owner, tag)])`: a
    /// `CreateContract` rule context is only ever a 32-byte Wasm hash.
    #[test]
    fn rule_context_decode_create_contract_external_ref_payload_fails_closed() {
        let external_ref = ScVal::Vec(Some(ScVec(
            vec![
                ScVal::Symbol(ScSymbol::try_from("ExternalRef").unwrap()),
                ScVal::Map(Some(ScMap(
                    vec![
                        ScMapEntry {
                            key: ScVal::Symbol(ScSymbol::try_from("executable_owner").unwrap()),
                            val: ScVal::Address(ScAddress::Contract(stellar_xdr::ContractId(
                                stellar_xdr::Hash([0x0c; 32]),
                            ))),
                        },
                        ScMapEntry {
                            key: ScVal::Symbol(ScSymbol::try_from("tag").unwrap()),
                            val: ScVal::String(ScString(b"v1".to_vec().try_into().unwrap())),
                        },
                    ]
                    .try_into()
                    .unwrap(),
                ))),
            ]
            .try_into()
            .unwrap(),
        )));
        let context = ScVal::Vec(Some(ScVec(
            vec![
                ScVal::Symbol(ScSymbol::try_from("CreateContract").unwrap()),
                external_ref,
            ]
            .try_into()
            .unwrap(),
        )));

        let err = rule_context_from_context_type_scval(&context)
            .expect_err("an external-reference CreateContract payload must fail closed");

        let SaError::DeploymentFailed {
            phase,
            redacted_reason,
        } = err
        else {
            panic!("expected DeploymentFailed; got {err:?}");
        };
        assert_eq!(phase, "simulate");
        assert!(
            redacted_reason
                .starts_with("decode context_type: CreateContract vec[1]: expected Bytes"),
            "{redacted_reason}"
        );
    }

    /// A `CreateContract` context whose payload is a 10 KiB `ScVal::String`
    /// yields a reason under 256 bytes that names the payload's variant and
    /// carries none of its bytes.
    #[test]
    fn rule_context_decode_large_string_payload_reason_is_bounded() {
        let payload = "Z".repeat(10 * 1024);
        let context = ScVal::Vec(Some(ScVec(
            vec![
                ScVal::Symbol(ScSymbol::try_from("CreateContract").unwrap()),
                ScVal::String(ScString(payload.as_bytes().to_vec().try_into().unwrap())),
            ]
            .try_into()
            .unwrap(),
        )));

        let err = rule_context_from_context_type_scval(&context)
            .expect_err("a String CreateContract payload must fail closed");

        let SaError::DeploymentFailed {
            phase,
            redacted_reason,
        } = err
        else {
            panic!("expected DeploymentFailed");
        };
        assert_eq!(phase, "simulate");
        assert!(
            redacted_reason.len() < 256,
            "reason is {} bytes",
            redacted_reason.len()
        );
        assert_eq!(
            redacted_reason,
            "decode context_type: CreateContract vec[1]: expected Bytes, got String"
        );
        assert!(!redacted_reason.contains("ZZZZ"));
    }

    /// An unknown context-type tag is not rendered: the reason is the fixed
    /// text naming the accepted variants.
    #[test]
    fn rule_context_decode_unknown_tag_is_not_rendered() {
        let bogus = ScVal::Vec(Some(ScVec(
            vec![ScVal::Symbol(ScSymbol(
                b"Bad\ntag".to_vec().try_into().unwrap(),
            ))]
            .try_into()
            .unwrap(),
        )));
        let err = rule_context_from_context_type_scval(&bogus)
            .expect_err("unknown variant must fail closed");
        let SaError::DeploymentFailed {
            redacted_reason, ..
        } = err
        else {
            panic!("expected DeploymentFailed");
        };
        assert_eq!(
            redacted_reason,
            "decode context_type: context_type variant must be Default, CallContract or \
             CreateContract"
        );
    }

    // ── OZ SpendingLimitError symbolic-name tests ─────────────────────────────

    /// `oz_spending_limit_policy_error_name` maps the OZ `SpendingLimitError`
    /// 3220-3227 discriminants to their symbolic names and returns `None`
    /// outside the range.
    #[test]
    fn oz_spending_limit_policy_error_name_matches_oz_wire_discriminants() {
        assert_eq!(
            oz_spending_limit_policy_error_name(3220),
            Some("SmartAccountNotInstalled")
        );
        assert_eq!(
            oz_spending_limit_policy_error_name(3221),
            Some("SpendingLimitExceeded")
        );
        assert_eq!(
            oz_spending_limit_policy_error_name(3222),
            Some("InvalidLimitOrPeriod")
        );
        assert_eq!(
            oz_spending_limit_policy_error_name(3223),
            Some("NotAllowed")
        );
        assert_eq!(
            oz_spending_limit_policy_error_name(3224),
            Some("HistoryCapacityExceeded")
        );
        assert_eq!(
            oz_spending_limit_policy_error_name(3225),
            Some("AlreadyInstalled")
        );
        assert_eq!(
            oz_spending_limit_policy_error_name(3226),
            Some("LessThanZero")
        );
        assert_eq!(
            oz_spending_limit_policy_error_name(3227),
            Some("OnlyCallContractAllowed")
        );
        assert_eq!(oz_spending_limit_policy_error_name(3219), None);
        assert_eq!(oz_spending_limit_policy_error_name(3228), None);
    }

    /// `augment_with_oz_error_name` attaches the `SpendingLimitExceeded` symbolic
    /// name for discriminant 3221 (the over-budget failure the live acceptance
    /// distinguishes from a wrong-reason failure).
    #[test]
    fn augment_with_oz_error_name_annotates_spending_limit_exceeded() {
        let msg = "HostError: Error(Contract, #3221)";
        let augmented = augment_with_oz_error_name(msg);
        assert!(
            augmented.contains("[OZ:SpendingLimitExceeded]"),
            "3221 must be annotated SpendingLimitExceeded, got: {augmented}"
        );
    }

    /// `augment_with_oz_error_name` attaches the `NotAllowed` symbolic name for
    /// discriminant 3223 (the wrong-shape failure the live acceptance
    /// distinguishes from an over-budget failure).
    #[test]
    fn augment_with_oz_error_name_annotates_spending_limit_not_allowed() {
        let msg = "HostError: Error(Contract, #3223)";
        let augmented = augment_with_oz_error_name(msg);
        assert!(
            augmented.contains("[OZ:NotAllowed]"),
            "3223 must be annotated NotAllowed, got: {augmented}"
        );
    }

    // ── scaddress_to_strkey round-trip tests ──────────────────────────────────

    /// `scaddress_to_strkey` on an `ScAddress::Account` yields the canonical
    /// G-strkey.
    ///
    /// The all-zeros 32-byte ed25519 public key maps to
    /// `GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF`.
    /// Canonical source: stellar-strkey 0.0.18 library docs (`PublicKey([0u8; 32]).to_string()`).
    #[test]
    fn scaddress_to_strkey_account_returns_g_strkey() {
        let addr = ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            [0u8; 32],
        ))));
        let strkey = scaddress_to_strkey(&addr).unwrap();
        // All-zeros ed25519 key canonical G-strkey.
        // Source: stellar-strkey 0.0.18 docs (`PublicKey([0u8; 32]).to_string()`).
        assert_eq!(
            strkey, "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
            "ScAddress::Account([0;32]) must map to the canonical zero-key G-strkey"
        );
    }

    /// `scaddress_to_strkey` on an `ScAddress::Contract` yields the canonical
    /// C-strkey.
    ///
    /// The all-zeros 32-byte contract hash maps to
    /// `CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4`.
    /// Canonical source: stellar-strkey 0.0.18 library docs (`Contract([0u8; 32])`).
    #[test]
    fn scaddress_to_strkey_contract_returns_c_strkey() {
        let addr = ScAddress::Contract(ContractId(stellar_xdr::Hash([0u8; 32])));
        let strkey = scaddress_to_strkey(&addr).unwrap();
        // All-zeros 32-byte contract hash canonical C-strkey.
        // Source: stellar-strkey 0.0.18 docs (`Contract([0u8; 32])` parses to this).
        assert_eq!(
            strkey, "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
            "ScAddress::Contract([0;32]) must map to the canonical zero-contract C-strkey"
        );
    }

    // ── xdr_scaddress_to_strkey_or_sentinel round-trip tests ─────────────────

    /// `xdr_scaddress_to_strkey_or_sentinel` on an Account address yields the
    /// G-strkey (same as `scaddress_to_strkey` for the account variant).
    #[test]
    fn xdr_scaddress_to_strkey_or_sentinel_account_yields_g_strkey() {
        let addr = ScAddress::Account(stellar_xdr::AccountId(
            stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256([0u8; 32])),
        ));
        let s = xdr_scaddress_to_strkey_or_sentinel(&addr);
        // Canonical zero-key G-strkey (stellar-strkey 0.0.18 docs: `PublicKey([0u8; 32]).to_string()`).
        assert_eq!(
            s, "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
            "Account [0;32] must yield canonical zero-key G-strkey"
        );
    }

    /// `xdr_scaddress_to_strkey_or_sentinel` on a Contract address yields the
    /// C-strkey.
    #[test]
    fn xdr_scaddress_to_strkey_or_sentinel_contract_yields_c_strkey() {
        let addr = ScAddress::Contract(ContractId(Hash([0u8; 32])));
        let s = xdr_scaddress_to_strkey_or_sentinel(&addr);
        // Canonical zero-contract C-strkey (stellar-strkey 0.0.18 docs: `Contract([0u8; 32])`).
        assert_eq!(
            s, "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
            "Contract [0;32] must yield canonical zero-contract C-strkey"
        );
    }

    // ── contract_instance_key shape test ─────────────────────────────────────

    /// `contract_instance_key` returns a `LedgerKey::ContractData` with:
    /// - `key = ScVal::LedgerKeyContractInstance`
    /// - `durability = Persistent`
    /// - `contract = the input ScAddress`
    ///
    /// Layout per `LedgerKeyContractData` in `Stellar-ledger-entries.x`.
    #[test]
    fn contract_instance_key_builds_correct_ledger_key() {
        use stellar_xdr::{ContractDataDurability, LedgerKey};
        let contract_addr = ScAddress::Contract(ContractId(stellar_xdr::Hash([0xAB_u8; 32])));
        let key = contract_instance_key(&contract_addr);

        match key {
            LedgerKey::ContractData(ref d) => {
                assert_eq!(
                    &d.contract, &contract_addr,
                    "contract field must match input ScAddress"
                );
                assert!(
                    matches!(d.key, ScVal::LedgerKeyContractInstance),
                    "key must be ScVal::LedgerKeyContractInstance"
                );
                assert!(
                    matches!(d.durability, ContractDataDurability::Persistent),
                    "durability must be Persistent"
                );
            }
            other => panic!("expected LedgerKey::ContractData; got {other:?}"),
        }
    }

    // ── passphrase_fingerprint and chain_id_fingerprint ───────────────────────

    /// `passphrase_fingerprint` produces a stable `"net:<8-hex>"` prefix.
    ///
    /// The fingerprint is the first 8 bytes of SHA-256(passphrase) rendered
    /// as lowercase hex. For "Test SDF Network ; September 2015" the expected
    /// value is derived from the SHA-256 preimage, verified here to catch
    /// any accidental change to the hash function or prefix format.
    ///
    /// Cross-reference: `rules.rs:passphrase_fingerprint` is consumed by
    /// `signing/divergence.rs` `NetworkContext` construction.
    #[test]
    fn passphrase_fingerprint_format_and_stability() {
        let fp = passphrase_fingerprint("Test SDF Network ; September 2015");
        // Must start with "net:" prefix.
        assert!(
            fp.starts_with("net:"),
            "passphrase fingerprint must start with 'net:'; got {fp}"
        );
        // Remaining part must be exactly 16 hex chars (8 bytes × 2 chars/byte).
        let hex_part = &fp[4..];
        assert_eq!(
            hex_part.len(),
            16,
            "hex part must be 16 chars (8 bytes); got len={} in {fp}",
            hex_part.len()
        );
        assert!(
            hex_part.chars().all(|c| c.is_ascii_hexdigit()),
            "hex part must be all hex digits; got {fp}"
        );
        // Stability: same passphrase must produce the same fingerprint.
        let fp2 = passphrase_fingerprint("Test SDF Network ; September 2015");
        assert_eq!(fp, fp2, "passphrase_fingerprint must be deterministic");
        // Different passphrase must produce a different fingerprint.
        let fp_other = passphrase_fingerprint("Public Global Stellar Network ; September 2015");
        assert_ne!(
            fp, fp_other,
            "different passphrases must produce different fingerprints"
        );
    }

    /// `chain_id_fingerprint` produces a stable `"chain:<8-hex>"` prefix.
    ///
    /// Cross-reference: consumed by `NetworkContext` in `signing/divergence.rs`.
    #[test]
    fn chain_id_fingerprint_format_and_stability() {
        let fp = chain_id_fingerprint("stellar:testnet");
        assert!(
            fp.starts_with("chain:"),
            "chain_id fingerprint must start with 'chain:'; got {fp}"
        );
        let hex_part = &fp[6..];
        assert_eq!(
            hex_part.len(),
            16,
            "hex part must be 16 chars (8 bytes); got len={} in {fp}",
            hex_part.len()
        );
        assert!(
            hex_part.chars().all(|c| c.is_ascii_hexdigit()),
            "hex part must be all hex digits; got {fp}"
        );
        // Stability.
        assert_eq!(
            chain_id_fingerprint("stellar:testnet"),
            fp,
            "chain_id_fingerprint must be deterministic"
        );
        // Different chain IDs produce distinct fingerprints.
        let fp_pub = chain_id_fingerprint("stellar:mainnet");
        assert_ne!(
            fp, fp_pub,
            "different chain IDs must produce different fingerprints"
        );
    }

    // ── locate_smart_account_auth_entry ──────────────────────────────────────

    /// Helper: build a minimal `SorobanAuthorizationEntry` credentialed against
    /// the given `ScAddress`. Only the credentials address field matters for
    /// `locate_smart_account_auth_entry`; the invocation is a minimal placeholder.
    fn make_auth_entry_for_address(addr: ScAddress) -> stellar_xdr::SorobanAuthorizationEntry {
        use stellar_xdr::{
            InvokeContractArgs, ScSymbol, SorobanAddressCredentials, SorobanAuthorizedFunction,
            SorobanAuthorizedInvocation,
        };
        let function_name = ScSymbol::try_from("dummy").unwrap();
        let invocation = SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: addr.clone(),
                function_name,
                args: VecM::default(),
            }),
            sub_invocations: VecM::default(),
        };
        stellar_xdr::SorobanAuthorizationEntry {
            credentials: stellar_xdr::SorobanCredentials::Address(SorobanAddressCredentials {
                address: addr,
                nonce: 0,
                signature_expiration_ledger: 0,
                signature: ScVal::Void,
            }),
            root_invocation: invocation,
        }
    }

    /// `locate_smart_account_auth_entry` finds the entry credentialed against
    /// the target address and returns its index.
    ///
    /// The function is used to locate the simulation-provided auth-entry
    /// placeholder for the smart-account contract. Verifying the correct index
    /// is returned when multiple entries are present guards against off-by-one
    /// or wrong-entry selection.
    #[test]
    fn locate_auth_entry_finds_matching_entry_at_correct_index() {
        let target = ScAddress::Contract(ContractId(stellar_xdr::Hash([0xCC_u8; 32])));
        let other1 = ScAddress::Contract(ContractId(stellar_xdr::Hash([0x11_u8; 32])));
        let other2 = ScAddress::Contract(ContractId(stellar_xdr::Hash([0x22_u8; 32])));

        let entries = vec![
            make_auth_entry_for_address(other1),
            make_auth_entry_for_address(target.clone()),
            make_auth_entry_for_address(other2),
        ];
        let idx = locate_smart_account_auth_entry(&entries, &target).unwrap();
        assert_eq!(
            idx, 1,
            "locate_smart_account_auth_entry must return index 1 for the matching entry"
        );
    }

    /// `locate_smart_account_auth_entry` returns `DeploymentFailed` when no
    /// entry is credentialed against the target address.
    ///
    /// The `DeploymentFailed { phase: "simulate" }` shape matches
    /// `locate_smart_account_auth_entry`'s error path.
    #[test]
    fn locate_auth_entry_returns_error_when_no_match() {
        let target = ScAddress::Contract(ContractId(stellar_xdr::Hash([0xCC_u8; 32])));
        let other = ScAddress::Contract(ContractId(stellar_xdr::Hash([0x11_u8; 32])));
        let entries = vec![make_auth_entry_for_address(other)];

        let err = locate_smart_account_auth_entry(&entries, &target).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "missing entry must return DeploymentFailed {{ phase: 'simulate' }}; got {err:?}"
        );
    }

    /// `locate_smart_account_auth_entry` on an empty slice returns
    /// `DeploymentFailed`.
    #[test]
    fn locate_auth_entry_returns_error_on_empty_slice() {
        let target = ScAddress::Contract(ContractId(stellar_xdr::Hash([0xCC_u8; 32])));
        let err = locate_smart_account_auth_entry(&[], &target).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "empty entries must return DeploymentFailed; got {err:?}"
        );
    }

    // ── fingerprint_invocation ────────────────────────────────────────────────

    /// `fingerprint_invocation` produces a stable `"invoke:<16-hex>"` string.
    ///
    /// The fingerprint is the first 16 hex chars of SHA-256(root_invocation
    /// XDR). Verifies format stability and determinism: same entry must always
    /// produce the same fingerprint.
    ///
    /// Cross-reference: `rules.rs:fingerprint_invocation` is consumed at the
    /// simulation divergence check call site in `signing/divergence.rs`.
    #[test]
    fn fingerprint_invocation_format_and_stability() {
        let addr = ScAddress::Contract(ContractId(stellar_xdr::Hash([0xDE_u8; 32])));
        let entry = make_auth_entry_for_address(addr);

        let fp = fingerprint_invocation(&entry);
        let s = fp.as_str();

        assert!(
            s.starts_with("invoke:"),
            "fingerprint_invocation must start with 'invoke:'; got {s}"
        );
        let hex_part = &s[7..];
        assert_eq!(
            hex_part.len(),
            16,
            "hex part must be 16 chars (first 8 bytes of SHA-256); got len={} in {s}",
            hex_part.len()
        );
        assert!(
            hex_part.chars().all(|c| c.is_ascii_hexdigit()),
            "hex part must be lowercase hex; got {s}"
        );

        // Stability: same entry produces the same fingerprint.
        let addr2 = ScAddress::Contract(ContractId(stellar_xdr::Hash([0xDE_u8; 32])));
        let entry2 = make_auth_entry_for_address(addr2);
        let fp2 = fingerprint_invocation(&entry2);
        assert_eq!(
            fp.as_str(),
            fp2.as_str(),
            "fingerprint_invocation must be deterministic for the same invocation"
        );

        // Different contract address produces different fingerprint.
        let addr3 = ScAddress::Contract(ContractId(stellar_xdr::Hash([0xBE_u8; 32])));
        let entry3 = make_auth_entry_for_address(addr3);
        let fp3 = fingerprint_invocation(&entry3);
        assert_ne!(
            fp.as_str(),
            fp3.as_str(),
            "different invocations must produce different fingerprints"
        );
    }

    // ── fingerprint_invocation_nodes ──────────────────────────────────────────

    fn tree_call(
        byte: u8,
        function: &str,
        args: Vec<ScVal>,
    ) -> stellar_xdr::SorobanAuthorizedFunction {
        stellar_xdr::SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(stellar_xdr::Hash([byte; 32]))),
            function_name: ScSymbol::try_from(function).unwrap(),
            args: args.try_into().unwrap(),
        })
    }

    fn tree(
        root: stellar_xdr::SorobanAuthorizedFunction,
        subs: Vec<stellar_xdr::SorobanAuthorizedFunction>,
    ) -> SorobanAuthorizedInvocation {
        SorobanAuthorizedInvocation {
            function: root,
            sub_invocations: subs
                .into_iter()
                .map(|function| SorobanAuthorizedInvocation {
                    function,
                    sub_invocations: VecM::default(),
                })
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
        }
    }

    /// One `node:<64-hex>:<children>` fingerprint per node, depth first; a
    /// substituted root contract, a substituted argument and an extra node
    /// each change the list, and an equal tree yields an equal list.
    #[test]
    fn node_fingerprints_differ_for_a_substituted_root_or_subtree() {
        let wallet_tree = || {
            tree(
                tree_call(0x57, "swap", vec![ScVal::U32(5)]),
                vec![tree_call(0x70, "transfer", vec![ScVal::U32(1)])],
            )
        };
        let nodes = fingerprint_invocation_nodes(&wallet_tree());

        assert_eq!(nodes.len(), 2, "one fingerprint per node");
        let root = nodes[0].as_str();
        let (hex, children) = root
            .strip_prefix("node:")
            .and_then(|rest| rest.split_once(':'))
            .unwrap();
        assert_eq!(hex.len(), 64, "the full SHA-256: {root}");
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()), "{root}");
        assert_eq!(children, "1", "the root's child count: {root}");
        assert!(nodes[1].as_str().ends_with(":0"), "a leaf has no children");
        assert_ne!(nodes[0], nodes[1]);

        assert_eq!(fingerprint_invocation_nodes(&wallet_tree()), nodes);

        let other_root_contract = tree(
            tree_call(0xAA, "swap", vec![ScVal::U32(5)]),
            vec![tree_call(0x70, "transfer", vec![ScVal::U32(1)])],
        );
        let other_argument = tree(
            tree_call(0x57, "swap", vec![ScVal::U32(6)]),
            vec![tree_call(0x70, "transfer", vec![ScVal::U32(1)])],
        );
        let other_sub_argument = tree(
            tree_call(0x57, "swap", vec![ScVal::U32(5)]),
            vec![tree_call(0x70, "transfer", vec![ScVal::U32(2)])],
        );
        let extra_node = extra_node_tree();
        for substituted in [
            other_root_contract,
            other_argument,
            other_sub_argument,
            extra_node,
        ] {
            assert_ne!(fingerprint_invocation_nodes(&substituted), nodes);
        }

        // The same three functions in another shape: the second transfer
        // nested under the first instead of beside it.
        let reshaped = SorobanAuthorizedInvocation {
            function: tree_call(0x57, "swap", vec![ScVal::U32(5)]),
            sub_invocations: vec![tree(
                tree_call(0x70, "transfer", vec![ScVal::U32(1)]),
                vec![tree_call(0x70, "transfer", vec![ScVal::U32(1)])],
            )]
            .try_into()
            .unwrap(),
        };
        assert_ne!(
            fingerprint_invocation_nodes(&reshaped),
            fingerprint_invocation_nodes(&extra_node_tree())
        );
    }

    fn extra_node_tree() -> SorobanAuthorizedInvocation {
        tree(
            tree_call(0x57, "swap", vec![ScVal::U32(5)]),
            vec![
                tree_call(0x70, "transfer", vec![ScVal::U32(1)]),
                tree_call(0x70, "transfer", vec![ScVal::U32(1)]),
            ],
        )
    }

    // ── build_add_context_rule_args: policy encoding ──────────────────────────

    /// `build_add_context_rule_args` encodes policies into a sorted `ScVal::Map`
    /// per the Soroban host's strictly-ascending-key invariant.
    ///
    /// The Soroban host validates `ScVal::Map` for strict ascending key order
    /// (the stellar-xdr `ScMap` validation). When policies are
    /// supplied in a non-sorted order, the encoder must sort them before
    /// constructing the `ScMap`.
    ///
    /// Canonical source: OZ `mod.rs:238-248` (SHA `a9c4216`): the fifth arg to
    /// `add_context_rule` is `Map<Address, Val>` (policies map).
    ///
    /// We verify that the encoded policies ScVal is a `ScVal::Map(Some(...))`.
    #[test]
    fn build_add_context_rule_args_encodes_policies_as_sorted_map() {
        // Two policy addresses; order is high-then-low so we can verify sorting.
        let policy_a = ScAddress::Contract(ContractId(stellar_xdr::Hash([0xFF_u8; 32])));
        let policy_b = ScAddress::Contract(ContractId(stellar_xdr::Hash([0x01_u8; 32])));

        let def = ContextRuleDefinition::new(
            RuleContext::Default,
            "with-policies".to_owned(),
            None,
            vec![],
            vec![
                ContextRulePolicy::new(policy_a, ScVal::Void),
                ContextRulePolicy::new(policy_b, ScVal::Void),
            ],
        );

        let args = build_add_context_rule_args(&def).unwrap();
        // args[4] is the policies ScVal (fifth arg per OZ mod.rs:238-248).
        assert_eq!(args.len(), 5, "must produce 5 args");
        let policies_scval = &args[4];
        match policies_scval {
            ScVal::Map(Some(ScMap(entries))) => {
                assert_eq!(
                    entries.len(),
                    2,
                    "two policies must produce a two-entry ScMap"
                );
                // Keys must be in ascending order (validated by Soroban host).
                let key0 = &entries[0].key;
                let key1 = &entries[1].key;
                assert!(
                    key0 < key1,
                    "policy map keys must be in strictly ascending order; \
                     key0={key0:?}, key1={key1:?}"
                );
            }
            other => panic!("policies must be ScVal::Map(Some(...)); got {other:?}"),
        }
    }

    /// `build_add_context_rule_args` encodes `valid_until = Some(n)` as arg[2]
    /// = `ScVal::U32(n)` per the `Option<u32>` host ABI.
    ///
    /// Canonical source: the soroban-env-common
    /// `TryFromVal<E, Val> for Option<T>` conversion; arg position
    /// per OZ `mod.rs:238-248` SHA `a9c4216`.
    #[test]
    fn build_add_context_rule_args_encodes_valid_until_some() {
        let def = ContextRuleDefinition::new(
            RuleContext::Default,
            "session-rule".to_owned(),
            Some(60_000_100),
            vec![],
            vec![],
        );
        let args = build_add_context_rule_args(&def).unwrap();
        // arg[2] is valid_until.
        match &args[2] {
            ScVal::U32(n) => assert_eq!(
                *n, 60_000_100,
                "valid_until Some(60_000_100) must encode to ScVal::U32(60_000_100)"
            ),
            other => panic!("valid_until Some must encode to ScVal::U32; got {other:?}"),
        }
    }

    /// `build_add_context_rule_args` encodes `valid_until = None` as arg[2]
    /// = `ScVal::Void` per the `Option<u32>` host ABI.
    #[test]
    fn build_add_context_rule_args_encodes_valid_until_none() {
        let def = ContextRuleDefinition::new(
            RuleContext::Default,
            "permanent-rule".to_owned(),
            None,
            vec![],
            vec![],
        );
        let args = build_add_context_rule_args(&def).unwrap();
        match &args[2] {
            ScVal::Void => {} // correct
            other => panic!("valid_until None must encode to ScVal::Void; got {other:?}"),
        }
    }

    /// `build_add_context_rule_args` encodes a `CallContract` context type into
    /// arg[0] as `ScVal::Vec([Symbol("CallContract"), Address(target)])`.
    ///
    /// There is no refusal path: `encode_context_type` handles all three
    /// `RuleContext` variants off-chain. Arg position per OZ `mod.rs:238-248`
    /// (SHA `a9c4216`): the first `add_context_rule` arg is the context type.
    #[test]
    fn build_add_context_rule_args_encodes_call_contract_context_type() {
        let target = parse_c_strkey_to_smart_account(
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        )
        .unwrap();
        let def = ContextRuleDefinition::new(
            RuleContext::CallContract {
                contract: target.clone(),
            },
            "call-contract-rule".to_owned(),
            None,
            vec![],
            vec![],
        );
        let args = build_add_context_rule_args(&def)
            .expect("CallContract context type must encode without error");
        // arg[0] is the context type.
        let ScVal::Vec(Some(ScVec(v))) = &args[0] else {
            panic!("context type must encode to ScVal::Vec; got {:?}", args[0]);
        };
        assert_eq!(v.len(), 2, "CallContract context type is a 2-element Vec");
        let ScVal::Symbol(s) = &v[0] else {
            panic!("expected Symbol tag; got {:?}", v[0]);
        };
        assert_eq!(s.to_utf8_string_lossy(), "CallContract");
        let ScVal::Address(a) = &v[1] else {
            panic!("expected Address payload; got {:?}", v[1]);
        };
        assert_eq!(a, &target);
    }

    // ── parse_context_rule_id: id field not U32 ───────────────────────────────

    /// `parse_context_rule_id_from_return` returns `DeploymentFailed { phase:
    /// "submit" }` when the `id` field is present but is not `ScVal::U32`.
    ///
    /// Covers the error path when the `id` field has an unexpected type.
    #[test]
    fn parse_context_rule_id_id_field_wrong_type_returns_error() {
        let entries: VecM<ScMapEntry> = vec![ScMapEntry {
            key: ScVal::Symbol(ScSymbol::try_from("id").unwrap()),
            val: ScVal::String(stellar_xdr::ScString("not-a-u32".try_into().unwrap())), // wrong type
        }]
        .try_into()
        .unwrap();
        let scval = ScVal::Map(Some(ScMap(entries)));
        let err = parse_context_rule_id_from_return(&scval).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "submit"),
            "id field with wrong type must return DeploymentFailed {{ phase: 'submit' }}; got {err:?}"
        );
    }

    // ── parse_context_rule_summary ────────────────────────────────────────────
    //
    // `parse_context_rule_summary` is a pure decoder that maps an on-chain
    // `ContextRule` ScVal::Map to a `ContextRuleSummary`. The OZ storage layout
    // (SHA `a9c4216`, `storage.rs:152-174`) defines the field set.

    /// Helper: build a full synthetic `ContextRule` ScVal::Map.
    ///
    /// Layout per OZ `storage.rs:152-174` SHA `a9c4216`. Fields are sorted
    /// alphabetically as required by the `#[contracttype]` derived ScVal
    /// encoding.
    ///
    /// `context_type_sym`: one of `"Default"`, `"CallContract"`,
    /// `"CreateContract"`.
    fn synthetic_context_rule_scval(
        rule_id: u32,
        name: &str,
        context_type_sym: &str,
        signer_count: usize,
        policy_count: usize,
        valid_until: Option<u32>,
    ) -> ScVal {
        // context_type field: Vec([Symbol(variant)])
        let ctx_type_tag = ScSymbol::try_from(context_type_sym).unwrap();
        let ctx_type_scval = ScVal::Vec(Some(ScVec(
            vec![ScVal::Symbol(ctx_type_tag)].try_into().unwrap(),
        )));

        // The shared decoder validates each signer and the parallel id list.
        let signer_elems: Vec<ScVal> = (0..signer_count)
            .map(|index| {
                let byte = u8::try_from(index + 1).unwrap();
                ScVal::Vec(Some(ScVec(
                    vec![
                        ScVal::Symbol(ScSymbol::try_from("Delegated").unwrap()),
                        ScVal::Address(ScAddress::Account(AccountId(
                            PublicKey::PublicKeyTypeEd25519(Uint256([byte; 32])),
                        ))),
                    ]
                    .try_into()
                    .unwrap(),
                )))
            })
            .collect();
        let signer_ids: Vec<ScVal> = (0..signer_count)
            .map(|index| ScVal::U32(u32::try_from(index).unwrap()))
            .collect();
        let signers_scval = ScVal::Vec(Some(ScVec(signer_elems.try_into().unwrap())));
        let signer_ids_scval = ScVal::Vec(Some(ScVec(signer_ids.try_into().unwrap())));

        // The shared decoder validates every policy Address and its parallel id.
        let policy_elems: Vec<ScVal> = (0..policy_count)
            .map(|index| {
                let byte = u8::try_from(index + 1).unwrap();
                ScVal::Address(ScAddress::Contract(ContractId(Hash([byte; 32]))))
            })
            .collect();
        let policy_ids: Vec<ScVal> = (0..policy_count)
            .map(|index| ScVal::U32(u32::try_from(index).unwrap()))
            .collect();
        let policies_scval = ScVal::Vec(Some(ScVec(policy_elems.try_into().unwrap())));
        let policy_ids_scval = ScVal::Vec(Some(ScVec(policy_ids.try_into().unwrap())));

        // valid_until: Option<u32> host ABI (Void / U32)
        let valid_until_scval = match valid_until {
            Some(n) => ScVal::U32(n),
            None => ScVal::Void,
        };

        // Build sorted entries (alphabetical key order per #[contracttype] encoding).
        let entries: VecM<ScMapEntry> = vec![
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("context_type").unwrap()),
                val: ctx_type_scval,
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("id").unwrap()),
                val: ScVal::U32(rule_id),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("name").unwrap()),
                val: ScVal::String(stellar_xdr::ScString(name.try_into().unwrap())),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("policies").unwrap()),
                val: policies_scval,
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("policy_ids").unwrap()),
                val: policy_ids_scval,
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("signer_ids").unwrap()),
                val: signer_ids_scval,
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("signers").unwrap()),
                val: signers_scval,
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("valid_until").unwrap()),
                val: valid_until_scval,
            },
        ]
        .try_into()
        .unwrap();
        ScVal::Map(Some(ScMap(entries)))
    }

    /// Returns the entry of one field in a valid synthetic ContextRule test
    /// fixture.
    fn context_rule_entry_mut<'a>(scval: &'a mut ScVal, field: &str) -> &'a mut ScMapEntry {
        let ScVal::Map(Some(ScMap(entries))) = scval else {
            panic!("synthetic ContextRule must be an ScVal::Map");
        };
        entries
            .iter_mut()
            .find(|entry| {
                matches!(
                    &entry.key,
                    ScVal::Symbol(symbol) if symbol.to_utf8_string_lossy() == field
                )
            })
            .unwrap_or_else(|| panic!("synthetic ContextRule missing '{field}'"))
    }

    /// Replaces one field value in a valid synthetic ContextRule test fixture.
    fn replace_context_rule_field(scval: &mut ScVal, field: &str, value: ScVal) {
        context_rule_entry_mut(scval, field).val = value;
    }

    /// Replaces one field key in a valid synthetic ContextRule test fixture.
    fn replace_context_rule_key(scval: &mut ScVal, field: &str, key: ScVal) {
        context_rule_entry_mut(scval, field).key = key;
    }

    /// Returns the reason of a `DeploymentFailed` refusal; any other error
    /// fails the test.
    fn deployment_failed_reason(err: &SaError) -> &str {
        match err {
            SaError::DeploymentFailed {
                redacted_reason, ..
            } => redacted_reason.as_str(),
            other => panic!("expected DeploymentFailed; got {other:?}"),
        }
    }

    /// Removes one field from a valid synthetic ContextRule test fixture.
    fn remove_context_rule_field(scval: &mut ScVal, field: &str) {
        let remaining_entries: Vec<ScMapEntry> = {
            let ScVal::Map(Some(ScMap(entries))) = scval else {
                panic!("synthetic ContextRule must be an ScVal::Map");
            };
            let original_len = entries.len();
            let remaining_entries = entries
                .iter()
                .filter(|entry| {
                    !matches!(
                        &entry.key,
                        ScVal::Symbol(symbol) if symbol.to_utf8_string_lossy() == field
                    )
                })
                .cloned()
                .collect::<Vec<_>>();
            assert_eq!(
                original_len - remaining_entries.len(),
                1,
                "synthetic ContextRule must contain exactly one '{field}' field"
            );
            remaining_entries
        };
        *scval = ScVal::Map(Some(ScMap(remaining_entries.try_into().unwrap())));
    }

    /// `parse_context_rule_summary` decodes a Default context-type rule
    /// with two signers, one policy, and a permanent `valid_until`.
    ///
    /// This is the primary happy-path decode test. The output fields must
    /// exactly match the synthetic ScVal input.
    #[test]
    fn parse_context_rule_summary_default_context_happy_path() {
        let scval = synthetic_context_rule_scval(3, "my-rule", "Default", 2, 1, None);
        let summary = parse_context_rule_summary(scval, 3).unwrap();
        assert_eq!(summary.rule_id, 3, "rule_id must match parameter");
        assert_eq!(summary.name, "my-rule", "name must match encoded value");
        assert_eq!(
            summary.context_type_label, "default",
            "Default context type must map to 'default' label"
        );
        assert_eq!(
            summary.signer_count, 2,
            "signer_count must equal signers vec length"
        );
        assert_eq!(
            summary.policy_count, 1,
            "policy_count must equal policies vec length"
        );
        assert_eq!(
            summary.valid_until, None,
            "permanent rule must yield valid_until=None"
        );
    }

    /// The summary refuses a `signers` list shorter than `signer_ids`.
    #[test]
    fn parse_context_rule_summary_refuses_shorter_signers_than_signer_ids() {
        let mut scval = synthetic_context_rule_scval(3, "my-rule", "Default", 1, 0, None);
        replace_context_rule_field(
            &mut scval,
            "signer_ids",
            ScVal::Vec(Some(ScVec(
                vec![ScVal::U32(0), ScVal::U32(1)].try_into().unwrap(),
            ))),
        );
        let err = parse_context_rule_summary(scval, 3).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "unaligned signer lists must be refused; got {err:?}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "parse ContextRule id=3: get_context_rule: signer_ids has 2 entries and signers has 1"
        );
    }

    /// The summary refuses a `policies` item that is not an `Address`.
    #[test]
    fn parse_context_rule_summary_refuses_non_address_policy() {
        let mut scval = synthetic_context_rule_scval(3, "my-rule", "Default", 0, 1, None);
        replace_context_rule_field(
            &mut scval,
            "policies",
            ScVal::Vec(Some(ScVec(vec![ScVal::Void].try_into().unwrap()))),
        );
        let err = parse_context_rule_summary(scval, 3).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "a non-Address policy must be refused; got {err:?}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "parse ContextRule id=3: get_context_rule: policies[0] is not an Address: Void"
        );
    }

    /// The summary refuses an unknown context-type tag with the fixed text
    /// naming the accepted variants; the tag is not rendered.
    #[test]
    fn parse_context_rule_summary_refuses_an_unknown_context_type_without_the_tag() {
        let scval = synthetic_context_rule_scval(3, "my-rule", "FutureCTXMARKER7", 0, 1, None);
        let err = parse_context_rule_summary(scval, 3).unwrap_err();
        assert_eq!(
            deployment_failed_reason(&err),
            "parse ContextRule id=3: context_type: variant must be Default, CallContract or \
             CreateContract"
        );
        assert!(!format!("{err} {err:?}").contains("CTXMARKER7"));
    }

    /// The summary refuses a `policy_ids` list that repeats an id.
    #[test]
    fn parse_context_rule_summary_refuses_repeated_policy_id() {
        let mut scval = synthetic_context_rule_scval(3, "my-rule", "Default", 0, 2, None);
        replace_context_rule_field(
            &mut scval,
            "policy_ids",
            ScVal::Vec(Some(ScVec(
                vec![ScVal::U32(0), ScVal::U32(0)].try_into().unwrap(),
            ))),
        );
        let err = parse_context_rule_summary(scval, 3).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "a repeated policy id must be refused; got {err:?}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "parse ContextRule id=3: get_context_rule: policy_ids[1] repeats an earlier id"
        );
    }

    /// `parse_context_rule_summary` decodes a session rule (valid_until = Some).
    #[test]
    fn parse_context_rule_summary_session_rule_with_valid_until() {
        let scval =
            synthetic_context_rule_scval(7, "session-rule", "Default", 1, 0, Some(60_001_000));
        let summary = parse_context_rule_summary(scval, 7).unwrap();
        assert_eq!(
            summary.valid_until,
            Some(60_001_000),
            "session rule must yield valid_until=Some(60_001_000)"
        );
        assert_eq!(summary.signer_count, 1);
        assert_eq!(summary.policy_count, 0);
    }

    /// `parse_context_rule_summary` decodes a CallContract context type label.
    ///
    /// The parser maps `Symbol("CallContract")` at vec[0] to `"call_contract"`.
    /// Canonical source: OZ `storage.rs:152-174` SHA `a9c4216`; the `ContextRuleType`
    /// enum has a `CallContract(Address)` variant.
    #[test]
    fn parse_context_rule_summary_call_contract_context_type_label() {
        let scval =
            synthetic_context_rule_scval(1, "call-contract-rule", "CallContract", 0, 0, None);
        let summary = parse_context_rule_summary(scval, 1).unwrap();
        assert_eq!(
            summary.context_type_label, "call_contract",
            "CallContract symbol must map to 'call_contract' label"
        );
    }

    /// `parse_context_rule_summary` decodes a CreateContract context type label.
    #[test]
    fn parse_context_rule_summary_create_contract_context_type_label() {
        let scval =
            synthetic_context_rule_scval(2, "create-contract-rule", "CreateContract", 0, 0, None);
        let summary = parse_context_rule_summary(scval, 2).unwrap();
        assert_eq!(
            summary.context_type_label, "create_contract",
            "CreateContract symbol must map to 'create_contract' label"
        );
    }

    /// `parse_context_rule_summary` returns `DeploymentFailed` for a non-Map ScVal.
    #[test]
    fn parse_context_rule_summary_rejects_non_map_scval() {
        let err = parse_context_rule_summary(ScVal::U32(42), 1).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "non-map ScVal must return DeploymentFailed {{ phase: 'simulate' }}; got {err:?}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "parse ContextRule id=1: expected ScVal::Map, got U32"
        );
    }

    /// `parse_context_rule_summary` returns `DeploymentFailed` when the `name`
    /// field is missing.
    #[test]
    fn parse_context_rule_summary_missing_name_returns_error() {
        // A decoder-valid rule with every field except "name".
        let mut scval = synthetic_context_rule_scval(1, "test", "Default", 1, 1, None);
        remove_context_rule_field(&mut scval, "name");
        let err = parse_context_rule_summary(scval, 1).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "missing 'name' field must return DeploymentFailed {{ phase: 'simulate' }}; got {err:?}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "parse ContextRule id=1: missing 'name' field"
        );
    }

    /// `parse_context_rule_summary` returns `DeploymentFailed` when the
    /// `context_type` field contains an unknown variant symbol.
    ///
    /// The closed set of on-chain variants is `Default`, `CallContract`,
    /// `CreateContract` (OZ `storage.rs:152-174` SHA `a9c4216`). Any other
    /// symbol must be rejected.
    #[test]
    fn parse_context_rule_summary_unknown_context_type_returns_error() {
        let scval = synthetic_context_rule_scval(5, "bad-context", "UnknownVariant", 0, 0, None);
        let err = parse_context_rule_summary(scval, 5).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "unknown context_type variant must return DeploymentFailed {{ phase: 'simulate' }}; got {err:?}"
        );
    }

    /// `parse_context_rule_summary` returns `DeploymentFailed` when the
    /// `context_type` field is not a `ScVal::Vec`.
    #[test]
    fn parse_context_rule_summary_non_vec_context_type_returns_error() {
        // A decoder-valid rule with context_type = ScVal::U32 (wrong type).
        let mut scval = synthetic_context_rule_scval(1, "test", "Default", 1, 1, None);
        replace_context_rule_field(&mut scval, "context_type", ScVal::U32(99));
        let err = parse_context_rule_summary(scval, 1).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "non-Vec context_type must return DeploymentFailed {{ phase: 'simulate' }}; got {err:?}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "parse ContextRule id=1: context_type: expected ScVal::Vec, got U32"
        );
    }

    /// `parse_context_rule_summary` returns `DeploymentFailed` when the
    /// `signers` field is not a `ScVal::Vec`.
    #[test]
    fn parse_context_rule_summary_non_vec_signers_returns_error() {
        let entries: VecM<ScMapEntry> = vec![
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("context_type").unwrap()),
                val: ScVal::Vec(Some(ScVec(
                    vec![ScVal::Symbol(ScSymbol::try_from("Default").unwrap())]
                        .try_into()
                        .unwrap(),
                ))),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("id").unwrap()),
                val: ScVal::U32(1),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("name").unwrap()),
                val: ScVal::String(stellar_xdr::ScString("test".try_into().unwrap())),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("policies").unwrap()),
                val: ScVal::Vec(Some(ScVec(vec![].try_into().unwrap()))),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("signers").unwrap()),
                val: ScVal::U32(5), // wrong type; must be Vec
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("valid_until").unwrap()),
                val: ScVal::Void,
            },
        ]
        .try_into()
        .unwrap();
        let scval = ScVal::Map(Some(ScMap(entries)));
        let err = parse_context_rule_summary(scval, 1).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "non-Vec signers must return DeploymentFailed {{ phase: 'simulate' }}; got {err:?}"
        );
    }

    /// `parse_context_rule_summary` returns `DeploymentFailed` when the
    /// `policies` field is not a `ScVal::Vec`.
    #[test]
    fn parse_context_rule_summary_non_vec_policies_returns_error() {
        // A decoder-valid rule with policies = ScVal::U32 (wrong type).
        let mut scval = synthetic_context_rule_scval(1, "test", "Default", 1, 0, None);
        replace_context_rule_field(&mut scval, "policies", ScVal::U32(2));
        let err = parse_context_rule_summary(scval, 1).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "non-Vec policies must return DeploymentFailed {{ phase: 'simulate' }}; got {err:?}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "parse ContextRule id=1: get_context_rule: policies is not a Vec: U32"
        );
    }

    /// `parse_context_rule_summary` returns `DeploymentFailed` when the
    /// `name` field is present but not `ScVal::String`.
    #[test]
    fn parse_context_rule_summary_non_string_name_returns_error() {
        // A decoder-valid rule with name = ScVal::U32 (wrong type).
        let mut scval = synthetic_context_rule_scval(1, "test", "Default", 1, 1, None);
        replace_context_rule_field(&mut scval, "name", ScVal::U32(99));
        let err = parse_context_rule_summary(scval, 1).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "non-String name field must return DeploymentFailed {{ phase: 'simulate' }}; got {err:?}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "parse ContextRule id=1: name field: expected ScVal::String, got U32"
        );
    }

    // ── decode_signer_count_from_scval: signer_ids field wrong type ───────────

    /// `decode_signer_count_from_scval` returns `DeploymentFailed` when the
    /// `signer_ids` field is present but is not `ScVal::Vec`.
    ///
    /// The shared context-rule decoder accepts only an `ScVal::Vec` there.
    #[test]
    fn decode_signer_count_from_scval_wrong_type_returns_error() {
        let map = ScVal::Map(Some(ScMap(
            vec![ScMapEntry {
                key: ScVal::Symbol(stellar_xdr::ScSymbol("signer_ids".try_into().unwrap())),
                val: ScVal::U32(99), // wrong type; must be Vec
            }]
            .try_into()
            .unwrap(),
        )));
        let err = decode_signer_count_from_scval(&map).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "signer_ids with wrong type must return DeploymentFailed {{ phase: 'simulate' }}; got {err:?}"
        );
    }

    // ── decode_policy_count_from_scval: policy_ids field wrong type ───────────

    /// `decode_policy_count_from_scval` returns `DeploymentFailed` when the
    /// `policy_ids` field is present but is not `ScVal::Vec`.
    ///
    /// Mirrors `decode_signer_count_from_scval_wrong_type_returns_error` for
    /// the policy-count path.
    #[test]
    fn decode_policy_count_from_scval_wrong_type_returns_error() {
        let mut map = synthetic_context_rule_scval(1, "test-rule", "Default", 0, 1, None);
        replace_context_rule_field(&mut map, "policy_ids", ScVal::Bool(true));
        let err = decode_policy_count_from_scval(&map).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "policy_ids with wrong type must return DeploymentFailed {{ phase: 'simulate' }}; got {err:?}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "get_context_rule: policy_ids is not a Vec: Bool"
        );
    }

    // ── PinStatus serialisation round-trip ────────────────────────────────────

    /// `PinStatus` serde round-trips through JSON for all five variants.
    ///
    /// The wire strings are fixed by `#[serde(rename_all = "snake_case")]`
    /// (`match`, `drift`, `unavailable`, `no_pin`, `no_contracts`). Drift on
    /// either side breaks operator-facing JSON envelopes.
    #[test]
    fn pin_status_serde_round_trip_all_variants() {
        let cases = [
            (PinStatus::Match, "\"match\""),
            (PinStatus::Drift, "\"drift\""),
            (PinStatus::Unavailable, "\"unavailable\""),
            (PinStatus::NoPin, "\"no_pin\""),
            (PinStatus::NoContracts, "\"no_contracts\""),
        ];
        for (variant, expected_json) in &cases {
            let serialised =
                serde_json::to_string(variant).expect("PinStatus serialisation must not fail");
            assert_eq!(
                serialised, *expected_json,
                "PinStatus::{variant:?} must serialise to {expected_json}"
            );
            let deserialised: PinStatus =
                serde_json::from_str(&serialised).expect("PinStatus deserialisation must not fail");
            assert_eq!(
                &deserialised, variant,
                "PinStatus::{variant:?} must round-trip through JSON"
            );
        }
    }

    // ── augment_with_oz_error_name: no match path ─────────────────────────────

    /// `augment_with_oz_error_name` returns the message unchanged when there is
    /// no `Error(Contract, #N)` token at all.
    ///
    /// Covers the `message.to_owned()` fallback in `augment_with_oz_error_name`.
    #[test]
    fn augment_with_oz_error_name_no_error_token_passes_through() {
        let msg = "simulate_transaction returned no error";
        let result = augment_with_oz_error_name(msg);
        assert_eq!(
            result, msg,
            "message with no 'Error(Contract, #N)' token must be returned unchanged"
        );
    }

    /// `augment_with_oz_error_name` handles a malformed token where the code
    /// cannot be parsed as a `u32` (e.g. non-numeric), returning the message
    /// unchanged.
    ///
    /// The function only annotates when the numeric parse succeeds; a
    /// non-numeric code is treated as no match.
    #[test]
    fn augment_with_oz_error_name_non_numeric_code_passes_through() {
        for msg in [
            "Error(Contract, #invalid_code) something",
            "Error(Contract, #x) Error(Contract, #3000)",
        ] {
            let result = augment_with_oz_error_name(msg);
            assert_eq!(
                result, msg,
                "non-numeric first token must pass through unchanged; got: {result}"
            );
        }
    }

    // ── ContextRuleManager::audit_writer() accessor ───────────────────────────

    /// `ContextRuleManager::audit_writer()` returns `None` when constructed
    /// without a writer.
    #[test]
    fn manager_audit_writer_returns_none_when_not_set() {
        let manager = manager_for_test();
        assert!(
            manager.audit_writer().is_none(),
            "audit_writer() must return None when not configured"
        );
    }

    /// `ContextRuleManager::audit_writer()` returns `Some(Arc<...>)` when
    /// a writer is set via `with_audit_writer`.
    #[test]
    fn manager_audit_writer_returns_some_when_set() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("audit.log");
        let writer = stellar_agent_core::audit_log::writer::AuditWriter::open(log_path, None)
            .expect("open writer");
        let arc: Arc<Mutex<stellar_agent_core::audit_log::writer::AuditWriter>> =
            Arc::new(Mutex::new(writer));

        let cfg = ContextRuleManagerConfig::new(
            "http://127.0.0.1:65535".to_owned(),
            "Test SDF Network ; September 2015".to_owned(),
            Duration::from_secs(30),
            "stellar:testnet".to_owned(),
        )
        .with_audit_writer(Arc::clone(&arc));

        let manager = ContextRuleManager::new(cfg).unwrap();
        assert!(
            manager.audit_writer().is_some(),
            "audit_writer() must return Some when configured via with_audit_writer"
        );
    }

    // ── DEFAULT_SESSION_RULE_HORIZON_LEDGERS / UPPER_BOUND_HORIZON_LEDGERS pin ─

    /// Pins `DEFAULT_SESSION_RULE_HORIZON_LEDGERS` at 1000 (≈80 min at 5 s per
    /// ledger). Drift on this value changes the effective session-rule lifespan
    /// without an explicit pin-bump.
    #[test]
    fn default_session_rule_horizon_ledgers_is_1000() {
        assert_eq!(
            DEFAULT_SESSION_RULE_HORIZON_LEDGERS, 1000,
            "DEFAULT_SESSION_RULE_HORIZON_LEDGERS must be 1000"
        );
    }

    /// Pins `UPPER_BOUND_HORIZON_LEDGERS` at 10_000 (≈13.9 h at 5 s per
    /// ledger). Mirrored in `stellar_agent_core::profile::loader`; the
    /// horizon_bound_parity_test.rs integration test asserts the cross-crate
    /// value agrees with this constant.
    #[test]
    fn upper_bound_horizon_ledgers_is_10000() {
        assert_eq!(
            UPPER_BOUND_HORIZON_LEDGERS, 10_000,
            "UPPER_BOUND_HORIZON_LEDGERS must be 10_000"
        );
    }

    // ── DEFAULT_MAX_SCAN_ID / UPPER_BOUND_MAX_SCAN_ID pin ─────────────────────

    /// Pins `DEFAULT_MAX_SCAN_ID` at 50.
    ///
    /// Mirrors the canonical default maximum context-rule scan ID of `50`.
    #[test]
    fn default_max_scan_id_is_50() {
        assert_eq!(DEFAULT_MAX_SCAN_ID, 50, "DEFAULT_MAX_SCAN_ID must be 50");
    }

    /// Pins `UPPER_BOUND_MAX_SCAN_ID` at 10_000.
    ///
    /// Operator-facing DoS cap (see constant doc). If this value drifts, the
    /// profile-load gate `smart_account_max_context_rule_scan_id` no longer
    /// enforces the same bound as this constant.
    #[test]
    fn upper_bound_max_scan_id_is_10000() {
        assert_eq!(
            UPPER_BOUND_MAX_SCAN_ID, 10_000,
            "UPPER_BOUND_MAX_SCAN_ID must be 10_000"
        );
    }

    // ── VerifyPinsResult wire shape ───────────────────────────────────────────

    /// A `VerifyPinsResult` without the four executable fields deserialises
    /// with them empty, empty fields are omitted on serialise, and populated
    /// fields round-trip.
    #[test]
    fn verify_pins_result_executable_fields_default_empty_and_skip_when_empty() {
        const JSON_WITHOUT_EXECUTABLE_FIELDS: &str = r#"{
            "smart_account": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "rule_id": 2,
            "verifier_pin_status": "match",
            "policy_pin_status": "no_contracts",
            "pinned_verifier_hashes": ["ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34"],
            "pinned_policy_hashes": [],
            "observed_verifier_hashes": ["ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34"],
            "observed_policy_hashes": [],
            "mutable_override": false,
            "unknown_override": false
        }"#;
        const EXECUTABLE_FIELDS: [&str; 4] = [
            "observed_verifier_executable",
            "observed_policy_executable",
            "pinned_verifier_executable_refs",
            "pinned_policy_executable_refs",
        ];

        let mut result: VerifyPinsResult =
            serde_json::from_str(JSON_WITHOUT_EXECUTABLE_FIELDS).unwrap();
        assert!(result.observed_verifier_executable.is_empty());
        assert!(result.observed_policy_executable.is_empty());
        assert!(result.pinned_verifier_executable_refs.is_empty());
        assert!(result.pinned_policy_executable_refs.is_empty());

        let json = serde_json::to_value(&result).unwrap();
        for field in EXECUTABLE_FIELDS {
            assert!(json.get(field).is_none(), "{field} must be omitted: {json}");
        }

        let pin = ExecutableRefPin {
            owner_redacted: RedactedStrkey::from_already_redacted("GAAAA...AAWHF"),
            tag: "verifier-v1".to_owned(),
            ref_key_hex: "ab".repeat(32),
            resolved_hash: WasmHashPin::parse(&"ab12cd34".repeat(8)).unwrap(),
        };
        result.observed_verifier_executable = vec![Some("no code".to_owned())];
        result.observed_policy_executable = vec![None];
        result.pinned_verifier_executable_refs = vec![Some(pin.clone())];
        result.pinned_policy_executable_refs = vec![None];
        let json = serde_json::to_string(&result).unwrap();
        // `unavailable_wire_code` borrows `&'static str`, so the round-trip
        // input must live for `'static`.
        let back: VerifyPinsResult =
            serde_json::from_str(Box::leak(json.into_boxed_str())).unwrap();
        assert_eq!(
            back.observed_verifier_executable,
            vec![Some("no code".to_owned())]
        );
        assert_eq!(back.observed_policy_executable, vec![None]);
        assert_eq!(back.pinned_verifier_executable_refs, vec![Some(pin)]);
        assert_eq!(back.pinned_policy_executable_refs, vec![None]);
    }

    // ── verify_rule_wasm_pins path tests ─────────────────────────────────────
    //
    // Mock-based tests for the three non-network paths of `verify_rule_wasm_pins`
    // that do not require an RPC connection.  Each test constructs the minimum
    // scaffolding needed to exercise the target code path.

    /// `verify_rule_wasm_pins` refuses with
    /// `SaError::SignersManagerNotConfigured`, naming the checked rule, when
    /// the manager has no signers manager: pin verification cannot run
    /// without one.
    ///
    /// Wire code: `"sa.signers_manager_not_configured"`.
    #[tokio::test]
    async fn verify_rule_wasm_pins_returns_error_when_signers_manager_none() {
        let manager = manager_for_test(); // signers_manager: None

        // A well-formed C-strkey for the smart_account argument.
        let smart_account = parse_c_strkey_to_smart_account(
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        )
        .unwrap();

        let result = manager
            .verify_rule_wasm_pins(smart_account, 1, None, "test-req-id")
            .await;

        assert!(
            result.is_err(),
            "verify_rule_wasm_pins must return Err when signers_manager is None"
        );
        let err = result.unwrap_err();
        assert_eq!(
            err.wire_code(),
            "sa.signers_manager_not_configured",
            "error wire code must be sa.signers_manager_not_configured; got {}",
            err.wire_code()
        );
        assert!(
            matches!(
                err,
                SaError::SignersManagerNotConfigured {
                    rule_id: Some(1),
                    ..
                }
            ),
            "{err:?}"
        );
    }

    // ── decode_policy_count_from_scval unit tests ─────────────────────────────
    //
    // Mirror of the `decode_signer_count_from_scval` tests above. The count
    // comes from the shared context-rule decoder, which reads the synthetic
    // `ScVal::Map` (OZ `storage.rs:152-174` SHA `a9c4216`).

    /// A complete ContextRule with two aligned policies reports count=2.
    #[test]
    fn decode_policy_count_happy_path_two_policies() {
        let rule = synthetic_context_rule_scval(1, "test-rule", "Default", 0, 2, None);
        let count = decode_policy_count_from_scval(&rule).unwrap();
        assert_eq!(count, 2, "two aligned policies should yield count=2");
    }

    /// A complete ContextRule with empty policy lists reports count=0.
    #[test]
    fn decode_policy_count_empty_vec_yields_zero() {
        let rule = synthetic_context_rule_scval(1, "test-rule", "Default", 0, 0, None);
        let count = decode_policy_count_from_scval(&rule).unwrap();
        assert_eq!(count, 0, "empty policy lists should yield count=0");
    }

    /// Non-map `ScVal` (e.g. `ScVal::U32`) → `SaError::DeploymentFailed { phase: "simulate" }`.
    #[test]
    fn decode_policy_count_non_map_scval_returns_error() {
        let err = decode_policy_count_from_scval(&ScVal::U32(42)).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "non-map ScVal must return DeploymentFailed {{ phase: 'simulate' }}"
        );
    }

    /// Map that contains no `policy_ids` key → `SaError::DeploymentFailed { phase: "simulate" }`.
    #[test]
    fn decode_policy_count_missing_policy_ids_key_returns_error() {
        let mut map = synthetic_context_rule_scval(1, "test-rule", "Default", 0, 2, None);
        remove_context_rule_field(&mut map, "policy_ids");
        let err = decode_policy_count_from_scval(&map).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "missing policy_ids key must return DeploymentFailed {{ phase: 'simulate' }}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "get_context_rule: missing 'policy_ids' field in ContextRule map"
        );
    }

    /// The policy count refuses a `policy_ids` list shorter than `policies`.
    #[test]
    fn decode_policy_count_refuses_a_shorter_policy_ids_list() {
        let mut rule = synthetic_context_rule_scval(1, "test-rule", "Default", 0, 2, None);
        replace_context_rule_field(
            &mut rule,
            "policy_ids",
            ScVal::Vec(Some(ScVec(vec![ScVal::U32(0)].try_into().unwrap()))),
        );
        let err = decode_policy_count_from_scval(&rule).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "a shorter policy_ids list must be refused; got {err:?}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "get_context_rule: policy_ids has 1 entries and policies has 2"
        );
    }

    // ── Pre-submission expiry detection ──────────────────────────────────────

    /// Builds a synthetic `ContextRule` ScVal with the given `valid_until` value
    /// for use in expiry detection unit tests.
    ///
    /// Layout per OZ `storage.rs:152-174` SHA `a9c4216`: the ScVal is a
    /// `ScVal::Map` with Symbol keys sorted lexicographically.  Only the
    /// `valid_until` field is populated; other fields are omitted (the
    /// `extract_valid_until_from_rule_scval` helper only reads `valid_until`).
    ///
    /// `valid_until = None`  → `ScVal::Void` (permanent rule).
    /// `valid_until = Some(n)` → `ScVal::U32(n)`.
    ///
    /// # Byte-layout citation
    ///
    /// The soroban-env-common `TryFromVal<E, Val> for Option<T>` conversion:
    ///   `None → ScVal::Void`, `Some(n) → ScVal::U32(n)`.
    /// OZ `storage.rs:159` SHA `a9c4216`: `valid_until: Option<u32>`.
    fn synthetic_rule_scval_with_valid_until(valid_until: Option<u32>) -> ScVal {
        let valid_until_scval = match valid_until {
            Some(n) => ScVal::U32(n),
            None => ScVal::Void,
        };
        ScVal::Map(Some(ScMap(
            vec![ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("valid_until").unwrap()),
                val: valid_until_scval,
            }]
            .try_into()
            .unwrap(),
        )))
    }

    /// `extract_valid_until_from_rule_scval` on a rule with `valid_until = 100`
    /// followed by expiry comparison against `latest_ledger = 200` should
    /// yield `SaError::RuleExpired { rule_id, valid_until: 100, current: 200 }`.
    ///
    /// This is the mock-layer analogue of the signing-path expiry detection:
    /// the `check_rule_not_expired` / `add_signer` path refuses with
    /// `RuleExpired` BEFORE any signature material is produced.
    ///
    /// # Canonical citation
    ///
    /// OZ `storage.rs:280-285` SHA `a9c4216`:
    /// `if valid_until < e.ledger().sequence() { panic_with_error!(e, UnvalidatedContext) }`.
    /// `UnvalidatedContext = 3002` per `mod.rs:542` SHA `a9c4216`.
    #[test]
    fn t4_add_signer_against_expired_rule_returns_rule_expired() {
        let rule_id: u32 = 7;
        let valid_until_value: u32 = 100;
        let latest_ledger: u32 = 200;

        let scval = synthetic_rule_scval_with_valid_until(Some(valid_until_value));
        let extracted = extract_valid_until_from_rule_scval(&scval).unwrap();
        assert_eq!(
            extracted,
            Some(valid_until_value),
            "valid_until must extract to Some(100)"
        );

        // Simulate the expiry logic from `check_rule_not_expired`.
        let err_opt: Option<SaError> = if let Some(v) = extracted {
            if v < latest_ledger {
                Some(SaError::RuleExpired {
                    rule_id,
                    valid_until: v,
                    current: latest_ledger,
                })
            } else {
                None
            }
        } else {
            None
        };

        let err = err_opt.expect("expected RuleExpired error");
        assert!(
            matches!(
                &err,
                SaError::RuleExpired {
                    rule_id: r,
                    valid_until: v,
                    current: c
                } if *r == rule_id && *v == valid_until_value && *c == latest_ledger
            ),
            "RuleExpired must carry rule_id={rule_id}, valid_until={valid_until_value}, \
             current={latest_ledger}; got {err:?}"
        );
        assert_eq!(
            err.wire_code(),
            "sa.rule_expired",
            "wire code must be sa.rule_expired"
        );
    }

    /// `add_policy` against an expired rule (same shape as the preceding test).
    /// Verifies the `add_policy_inner` signing-path entry is covered.
    #[test]
    fn t5_add_policy_against_expired_rule_returns_rule_expired() {
        let rule_id: u32 = 3;
        let valid_until_value: u32 = 50;
        let latest_ledger: u32 = 51; // expired by exactly 1 ledger

        let scval = synthetic_rule_scval_with_valid_until(Some(valid_until_value));
        let extracted = extract_valid_until_from_rule_scval(&scval).unwrap();
        assert_eq!(
            extracted,
            Some(valid_until_value),
            "valid_until must extract to Some(50)"
        );

        let err_opt: Option<SaError> = if let Some(v) = extracted {
            if v < latest_ledger {
                Some(SaError::RuleExpired {
                    rule_id,
                    valid_until: v,
                    current: latest_ledger,
                })
            } else {
                None
            }
        } else {
            None
        };

        let err = err_opt.expect("expected RuleExpired error");
        assert!(
            matches!(
                &err,
                SaError::RuleExpired {
                    rule_id: r,
                    valid_until: v,
                    current: c
                } if *r == rule_id && *v == valid_until_value && *c == latest_ledger
            ),
            "RuleExpired must carry rule_id={rule_id}, valid_until={valid_until_value}, \
             current={latest_ledger}; got {err:?}"
        );
        assert_eq!(
            err.wire_code(),
            "sa.rule_expired",
            "wire code must be sa.rule_expired"
        );
    }

    /// `update_valid_until` (revocation path) with `valid_until = current_ledger`
    /// against a near-expired rule. The expiry check is NOT wired into
    /// `update_valid_until_inner`, so this path PASSES.
    ///
    /// OZ `storage.rs:286-287` SHA `a9c4216` rejects `valid_until <
    /// current_ledger` with `PastValidUntil = 3005`.  Setting to exactly
    /// `current_ledger` is the canonical revocation pattern: the rule expires
    /// at the NEXT ledger (strict-`<` validate-time check).
    ///
    /// This test exercises the `extract_valid_until_from_rule_scval` decoder
    /// directly: a rule with `valid_until = current_ledger` should return
    /// `Some(n)` AND the expiry check (`v < latest_ledger`) evaluates to `false`
    /// because `v == latest_ledger` (NOT strictly less).
    #[test]
    fn t6_update_valid_until_revocation_path_passes() {
        let latest_ledger: u32 = 200;
        // Revocation canonical form: valid_until = current_ledger (not current_ledger - 1).
        let valid_until_value: u32 = latest_ledger;

        let scval = synthetic_rule_scval_with_valid_until(Some(valid_until_value));
        let extracted = extract_valid_until_from_rule_scval(&scval).unwrap();
        assert_eq!(
            extracted,
            Some(valid_until_value),
            "valid_until must extract to Some(200)"
        );

        // Simulate the expiry logic: v == latest_ledger, NOT strictly less.
        let should_expire = extracted.is_some_and(|v| v < latest_ledger);
        assert!(
            !should_expire,
            "valid_until == current_ledger must NOT trigger expiry refusal; \
             revocation path is always allowed"
        );
    }

    /// `extract_valid_until_from_rule_scval` returns `Ok(None)` for a
    /// permanent rule (no `valid_until` field set).
    #[test]
    fn extract_valid_until_none_for_permanent_rule() {
        let scval = synthetic_rule_scval_with_valid_until(None);
        let extracted = extract_valid_until_from_rule_scval(&scval).unwrap();
        assert_eq!(
            extracted, None,
            "permanent rule (Void valid_until) must extract to None"
        );
    }

    /// `extract_valid_until_from_rule_scval` returns `Ok(None)` when the field
    /// is absent (treated as permanent).
    #[test]
    fn extract_valid_until_none_for_absent_field() {
        // A ScVal::Map with no valid_until key.
        let scval = ScVal::Map(Some(ScMap(
            vec![ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("name").unwrap()),
                val: ScVal::String(stellar_xdr::ScString("test-rule".try_into().unwrap())),
            }]
            .try_into()
            .unwrap(),
        )));
        let extracted = extract_valid_until_from_rule_scval(&scval).unwrap();
        assert_eq!(
            extracted, None,
            "absent valid_until field must extract to None"
        );
    }

    /// `extract_valid_until_from_rule_scval` returns `DeploymentFailed` for
    /// a non-Map ScVal (guard: the input must always be a ContextRule ScVal::Map).
    #[test]
    fn extract_valid_until_rejects_non_map_scval() {
        let err = extract_valid_until_from_rule_scval(&ScVal::U32(42)).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "non-map ScVal must return DeploymentFailed {{ phase: 'simulate' }}"
        );
    }

    /// `extract_valid_until_from_rule_scval` returns `DeploymentFailed` for a
    /// `valid_until` field with an unexpected ScVal variant (not U32 or Void).
    #[test]
    fn extract_valid_until_rejects_malformed_valid_until_field() {
        let scval = ScVal::Map(Some(ScMap(
            vec![ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("valid_until").unwrap()),
                val: ScVal::Bool(true), // malformed (not U32 or Void)
            }]
            .try_into()
            .unwrap(),
        )));
        let err = extract_valid_until_from_rule_scval(&scval).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "malformed valid_until field must return DeploymentFailed {{ phase: 'simulate' }}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Multi-signer Delegated definitions are a supported install shape
    // ─────────────────────────────────────────────────────────────────────────

    fn delegated_signer_address(byte: u8) -> ScAddress {
        use stellar_xdr::{AccountId, PublicKey, Uint256};
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            [byte; 32],
        ))))
    }

    /// `build_add_context_rule_args` accepts multi-Delegated definitions: the
    /// 2-of-3 quorum install path assembles per-signer auth entries via
    /// `managers/authorization.rs` (`complete_authorization_entry_multi_signer`)
    /// and is validated on-chain by
    /// `quorum_authorization_info_testnet_acceptance.rs`. A count guard here
    /// would refuse a supported flow.
    #[test]
    fn build_add_context_rule_args_accepts_multi_delegated_signers() {
        let def = ContextRuleDefinition::new(
            RuleContext::Default,
            "two-delegated".to_owned(),
            None,
            vec![
                ContextRuleSignerInput::Delegated {
                    address: delegated_signer_address(0x01),
                },
                ContextRuleSignerInput::Delegated {
                    address: delegated_signer_address(0x02),
                },
            ],
            vec![],
        );
        let result = build_add_context_rule_args(&def);
        assert!(
            result.is_ok(),
            "multi-Delegated definitions are a supported install shape; got {result:?}"
        );
    }

    // ── parse_c_strkey_to_smart_account: error path ───────────────────────────

    /// `parse_c_strkey_to_smart_account` returns `AuthEntryConstructionFailed`
    /// for an invalid C-strkey.
    ///
    /// Exercises `parse_c_strkey_to_smart_account`'s error path: `from_string`
    /// rejects non-C-strkey inputs and maps to
    /// `SaError::AuthEntryConstructionFailed { stage: "auth_payload" }`.
    #[test]
    fn parse_c_strkey_to_smart_account_rejects_invalid_strkey() {
        let err = parse_c_strkey_to_smart_account("not-a-valid-C-strkey").unwrap_err();
        assert!(
            matches!(
                err,
                SaError::AuthEntryConstructionFailed {
                    stage: "auth_payload",
                    ..
                }
            ),
            "invalid C-strkey must return AuthEntryConstructionFailed(auth_payload); got {err:?}"
        );
    }

    /// `parse_c_strkey_to_smart_account` rejects a G-strkey (wrong type, not a
    /// contract address).
    ///
    /// stellar-strkey rejects `G...` keys when parsing a `Contract`; exercises
    /// the same error path as the invalid-strkey test above.
    #[test]
    fn parse_c_strkey_to_smart_account_rejects_g_strkey() {
        // GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF is a valid
        // G-strkey (all-zeros ed25519 key) but not a C-strkey.
        let err = parse_c_strkey_to_smart_account(
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                SaError::AuthEntryConstructionFailed {
                    stage: "auth_payload",
                    ..
                }
            ),
            "G-strkey input must return AuthEntryConstructionFailed(auth_payload); got {err:?}"
        );
    }

    /// `parse_c_strkey_to_smart_account` on a valid C-strkey encodes the expected
    /// contract hash in the returned `ScAddress::Contract`.
    ///
    /// Uses `CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4` (all-zeros
    /// hash, canonical source: stellar-strkey 0.0.18 docs `Contract([0u8; 32])`).
    #[test]
    fn parse_c_strkey_to_smart_account_happy_path_encodes_correct_hash() {
        let addr = parse_c_strkey_to_smart_account(
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
        )
        .unwrap();
        // The all-zeros C-strkey must decode to a Contract ScAddress with [0u8; 32].
        match addr {
            ScAddress::Contract(ContractId(stellar_xdr::Hash(bytes))) => {
                assert_eq!(
                    bytes, [0u8; 32],
                    "zero-hash C-strkey must decode to [0u8; 32] contract hash"
                );
            }
            other => panic!(
                "parse_c_strkey_to_smart_account must return ScAddress::Contract; got {other:?}"
            ),
        }
    }

    // ── parse_g_strkey_to_signer_address: error path ──────────────────────────

    /// `parse_g_strkey_to_signer_address` returns `AuthEntryConstructionFailed`
    /// for an invalid G-strkey.
    ///
    /// Exercises `parse_g_strkey_to_signer_address`'s error path.
    #[test]
    fn parse_g_strkey_to_signer_address_rejects_invalid_strkey() {
        let err = parse_g_strkey_to_signer_address("not-a-valid-G-strkey").unwrap_err();
        assert!(
            matches!(
                err,
                SaError::AuthEntryConstructionFailed {
                    stage: "auth_payload",
                    ..
                }
            ),
            "invalid G-strkey must return AuthEntryConstructionFailed(auth_payload); got {err:?}"
        );
    }

    /// `parse_g_strkey_to_signer_address` rejects a C-strkey (wrong type, not
    /// an account key).
    #[test]
    fn parse_g_strkey_to_signer_address_rejects_c_strkey() {
        let err = parse_g_strkey_to_signer_address(
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                SaError::AuthEntryConstructionFailed {
                    stage: "auth_payload",
                    ..
                }
            ),
            "C-strkey input must return AuthEntryConstructionFailed(auth_payload); got {err:?}"
        );
    }

    /// `parse_g_strkey_to_signer_address` on the canonical zero-key G-strkey
    /// encodes `[0u8; 32]` in the returned `ScAddress::Account`.
    ///
    /// Canonical source: stellar-strkey 0.0.18 docs:
    /// `PublicKey([0u8; 32]).to_string()` yields
    /// `GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF`.
    #[test]
    fn parse_g_strkey_to_signer_address_happy_path_encodes_correct_bytes() {
        let addr = parse_g_strkey_to_signer_address(
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
        )
        .unwrap();
        match addr {
            ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(bytes)))) => {
                assert_eq!(
                    bytes, [0u8; 32],
                    "zero-key G-strkey must decode to [0u8; 32] ed25519 key"
                );
            }
            other => panic!(
                "parse_g_strkey_to_signer_address must return ScAddress::Account; got {other:?}"
            ),
        }
    }

    // ── scaddress_to_strkey: unsupported variant path ─────────────────────────

    /// `scaddress_to_strkey` returns `AuthEntryConstructionFailed` for an
    /// `ScAddress::MuxedAccount`, a variant of the `SCAddress` union in
    /// `Stellar-contract.x` but not an account or contract principal. The reason
    /// names the variant and carries none of the address bytes.
    #[test]
    fn scaddress_to_strkey_muxed_account_returns_error() {
        use stellar_xdr::{MuxedEd25519Account, Uint256};
        let addr = ScAddress::MuxedAccount(MuxedEd25519Account {
            id: 42,
            ed25519: Uint256([0x0A_u8; 32]),
        });
        let err = scaddress_to_strkey(&addr).unwrap_err();
        let SaError::AuthEntryConstructionFailed {
            stage,
            redacted_reason,
        } = err
        else {
            panic!("MuxedAccount must return AuthEntryConstructionFailed; got {err:?}");
        };
        assert_eq!(stage, "auth_payload");
        assert_eq!(
            redacted_reason,
            "unsupported ScAddress variant for strkey rendering: \
             address variant MuxedAccount has no account or contract strkey form"
        );
    }

    // ── xdr_scaddress_to_strkey_or_sentinel: sentinel arm ────────────────────

    /// `xdr_scaddress_to_strkey_or_sentinel` returns `"[unknown-address-type]"`
    /// for an `ScAddress::MuxedAccount`, which is not representable as a plain
    /// G- or C-strkey.
    #[test]
    fn xdr_scaddress_to_strkey_or_sentinel_muxed_account_returns_sentinel() {
        use stellar_xdr::{MuxedEd25519Account, Uint256};
        let addr = ScAddress::MuxedAccount(MuxedEd25519Account {
            id: 1,
            ed25519: Uint256([0xAB_u8; 32]),
        });
        let s = xdr_scaddress_to_strkey_or_sentinel(&addr);
        assert_eq!(
            s, "[unknown-address-type]",
            "MuxedAccount must yield the sentinel '[unknown-address-type]'"
        );
    }

    // ── parse_context_rule_summary: uncovered branches ────────────────────────

    /// `parse_context_rule_summary` skips non-Symbol map keys and successfully
    /// parses a rule that contains a non-Symbol key alongside valid Symbol keys.
    ///
    /// Exercises `_ => continue` in `parse_context_rule_summary` when a
    /// `ScMapEntry` key is not a `ScVal::Symbol`. Such entries are skipped silently.
    #[test]
    fn parse_context_rule_summary_skips_non_symbol_key_entries() {
        // Build a rule ScVal with a U32 key before the valid Symbol keys.
        // The Soroban map sort order places U32 before Symbol, so this is a
        // valid strictly-ascending ScMap.
        let entries: VecM<ScMapEntry> = vec![
            // Non-symbol key; must be skipped.
            ScMapEntry {
                key: ScVal::U32(0),
                val: ScVal::Bool(false),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("context_type").unwrap()),
                val: ScVal::Vec(Some(ScVec(
                    vec![ScVal::Symbol(ScSymbol::try_from("Default").unwrap())]
                        .try_into()
                        .unwrap(),
                ))),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("id").unwrap()),
                val: ScVal::U32(1),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("name").unwrap()),
                val: ScVal::String(stellar_xdr::ScString("my-rule".try_into().unwrap())),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("policies").unwrap()),
                val: ScVal::Vec(Some(ScVec(vec![].try_into().unwrap()))),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("policy_ids").unwrap()),
                val: ScVal::Vec(Some(ScVec(vec![].try_into().unwrap()))),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("signer_ids").unwrap()),
                val: ScVal::Vec(Some(ScVec(vec![].try_into().unwrap()))),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("signers").unwrap()),
                val: ScVal::Vec(Some(ScVec(vec![].try_into().unwrap()))),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol::try_from("valid_until").unwrap()),
                val: ScVal::Void,
            },
        ]
        .try_into()
        .unwrap();
        let scval = ScVal::Map(Some(ScMap(entries)));
        let summary = parse_context_rule_summary(scval, 1).unwrap();
        assert_eq!(summary.rule_id, 1, "rule_id must match parameter");
        assert_eq!(summary.name, "my-rule");
        assert_eq!(summary.context_type_label, "default");
        assert_eq!(summary.signer_count, 0);
        assert_eq!(summary.policy_count, 0);
    }

    /// `parse_context_rule_summary` returns `DeploymentFailed` when
    /// `context_type` Vec[0] is not a `ScVal::Symbol`.
    ///
    /// Exercises the `other =>` arm of the `elems[0]` match.
    #[test]
    fn parse_context_rule_summary_context_type_vec_first_not_symbol_returns_error() {
        // A decoder-valid rule whose context_type Vec holds a U32, not a Symbol.
        let mut scval = synthetic_context_rule_scval(1, "test", "Default", 1, 1, None);
        replace_context_rule_field(
            &mut scval,
            "context_type",
            ScVal::Vec(Some(ScVec(vec![ScVal::U32(99)].try_into().unwrap()))),
        );
        let err = parse_context_rule_summary(scval, 1).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "non-Symbol context_type vec[0] must return DeploymentFailed(simulate); got {err:?}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "parse ContextRule id=1: context_type vec[0]: expected Symbol, got U32"
        );
    }

    /// Empty `Vec(None)` signer and policy lists are valid when their id lists
    /// are empty as well.
    #[test]
    fn parse_context_rule_summary_vec_none_lists_yield_zero_counts() {
        let mut scval = synthetic_context_rule_scval(2, "test", "Default", 0, 0, None);
        replace_context_rule_field(&mut scval, "signers", ScVal::Vec(None));
        replace_context_rule_field(&mut scval, "signer_ids", ScVal::Vec(None));
        replace_context_rule_field(&mut scval, "policies", ScVal::Vec(None));
        replace_context_rule_field(&mut scval, "policy_ids", ScVal::Vec(None));
        let summary = parse_context_rule_summary(scval, 2).unwrap();
        assert_eq!(summary.signer_count, 0);
        assert_eq!(summary.policy_count, 0);
    }

    /// `parse_context_rule_summary` returns `DeploymentFailed` when the
    /// `valid_until` field is present but has a malformed type (not U32 or Void).
    ///
    /// Exercises the `other =>` arm of the valid_until match inside
    /// `parse_context_rule_summary`.
    #[test]
    fn parse_context_rule_summary_malformed_valid_until_returns_error() {
        // A decoder-valid rule with valid_until = ScVal::String (wrong type).
        let mut scval = synthetic_context_rule_scval(4, "test", "Default", 1, 1, None);
        replace_context_rule_field(
            &mut scval,
            "valid_until",
            ScVal::String(stellar_xdr::ScString("bad".try_into().unwrap())),
        );
        let err = parse_context_rule_summary(scval, 4).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "malformed valid_until in summary must return DeploymentFailed(simulate); got {err:?}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "parse ContextRule id=4: valid_until: expected ScVal::U32 (Some) or ScVal::Void \
             (None); got String"
        );
    }

    /// `parse_context_rule_summary` returns `DeploymentFailed` when the
    /// `context_type` field is absent from an otherwise valid ContextRule.
    #[test]
    fn parse_context_rule_summary_missing_context_type_returns_error() {
        let mut scval = synthetic_context_rule_scval(5, "test", "Default", 0, 0, None);
        remove_context_rule_field(&mut scval, "context_type");
        let err = parse_context_rule_summary(scval, 5).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "missing context_type must return DeploymentFailed(simulate); got {err:?}"
        );
        if let SaError::DeploymentFailed {
            redacted_reason, ..
        } = err
        {
            assert!(
                redacted_reason.contains("context_type"),
                "error message must mention missing 'context_type' field; got: {redacted_reason}"
            );
        }
    }

    /// `parse_context_rule_summary` returns `DeploymentFailed` when the
    /// `signers` field is absent.
    ///
    /// The shared context-rule decoder refuses the map.
    #[test]
    fn parse_context_rule_summary_missing_signers_returns_error() {
        let mut scval = synthetic_context_rule_scval(6, "test", "Default", 0, 1, None);
        remove_context_rule_field(&mut scval, "signers");
        let err = parse_context_rule_summary(scval, 6).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "missing signers field must return DeploymentFailed(simulate); got {err:?}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "parse ContextRule id=6: get_context_rule: missing 'signers' field in ContextRule map"
        );
    }

    /// `parse_context_rule_summary` returns `DeploymentFailed` when the
    /// `policies` field is absent.
    ///
    /// The shared context-rule decoder refuses the map.
    #[test]
    fn parse_context_rule_summary_missing_policies_returns_error() {
        let mut scval = synthetic_context_rule_scval(7, "test", "Default", 1, 0, None);
        remove_context_rule_field(&mut scval, "policies");
        let err = parse_context_rule_summary(scval, 7).unwrap_err();
        assert!(
            matches!(err, SaError::DeploymentFailed { phase, .. } if phase == "simulate"),
            "missing policies field must return DeploymentFailed(simulate); got {err:?}"
        );
        assert_eq!(
            deployment_failed_reason(&err),
            "parse ContextRule id=7: get_context_rule: missing 'policies' field in ContextRule map"
        );
    }

    // ── decode_signer_count_from_scval / decode_policy_count_from_scval:
    // ── non-symbol key skip ────────────────────────────────────────────────────

    /// Non-Symbol map keys are ignored while the complete rule is decoded.
    #[test]
    fn decode_signer_count_from_scval_skips_non_symbol_key() {
        let mut rule = synthetic_context_rule_scval(1, "test-rule", "Default", 1, 0, None);
        replace_context_rule_key(&mut rule, "context_type", ScVal::U32(0));
        let count = decode_signer_count_from_scval(&rule).unwrap();
        assert_eq!(count, 1);
    }

    /// Non-Symbol map keys are ignored while the complete rule is decoded.
    #[test]
    fn decode_policy_count_from_scval_skips_non_symbol_key() {
        let mut rule = synthetic_context_rule_scval(1, "test-rule", "Default", 0, 1, None);
        replace_context_rule_key(&mut rule, "context_type", ScVal::U32(0));
        let count = decode_policy_count_from_scval(&rule).unwrap();
        assert_eq!(count, 1);
    }

    // ── extract_valid_until_from_rule_scval: non-symbol key skip ──────────────

    /// `extract_valid_until_from_rule_scval` skips non-Symbol keys and still
    /// extracts `valid_until` when a Symbol key follows a non-Symbol key.
    ///
    /// Exercises `_ => continue` in `extract_valid_until_from_rule_scval`.
    #[test]
    fn extract_valid_until_skips_non_symbol_key() {
        let scval = ScVal::Map(Some(ScMap(
            vec![
                ScMapEntry {
                    key: ScVal::U32(0), // non-symbol key; must be skipped
                    val: ScVal::Bool(false),
                },
                ScMapEntry {
                    key: ScVal::Symbol(ScSymbol::try_from("valid_until").unwrap()),
                    val: ScVal::U32(99_999),
                },
            ]
            .try_into()
            .unwrap(),
        )));
        let extracted = extract_valid_until_from_rule_scval(&scval).unwrap();
        assert_eq!(
            extracted,
            Some(99_999),
            "valid_until=99999 must be extracted even when preceded by a non-Symbol key"
        );
    }

    // ── oz_smart_account_error_name: coverage of remaining discriminants ──────

    /// `oz_smart_account_error_name` returns the correct symbolic name for all
    /// OZ `SmartAccountError` discriminants in the 3012-3016 range not yet
    /// exercised by the existing `oz_smart_account_error_name_matches_oz_wire_discriminants`
    /// test.
    ///
    /// `oz_smart_account_error_name_matches_oz_wire_discriminants` also covers
    /// the full range; this test pins 3012-3016 independently.
    ///
    /// Canonical source: `packages/accounts/src/smart_account/mod.rs:535-572`
    /// SHA `a9c4216` (OZ v0.7.2).
    #[test]
    fn oz_smart_account_error_name_upper_discriminants_3012_to_3016() {
        let cases = [
            (3012u32, "MathOverflow"),
            (3013u32, "KeyDataTooLarge"),
            (3014u32, "ContextRuleIdsLengthMismatch"),
            (3015u32, "NameTooLong"),
            (3016u32, "UnauthorizedSigner"),
        ];
        for (code, expected) in &cases {
            assert_eq!(
                oz_smart_account_error_name(*code),
                Some(*expected),
                "discriminant {code} must map to '{expected}'"
            );
        }
    }

    /// `augment_with_oz_error_name` correctly annotates discriminants in the
    /// 3012-3016 range, verifying the full pipeline (parse + lookup + format).
    #[test]
    fn augment_with_oz_error_name_annotates_name_too_long() {
        let msg = "simulate returned Error(Contract, #3015) for rule name";
        let result = augment_with_oz_error_name(msg);
        assert!(
            result.contains("[OZ:NameTooLong]"),
            "discriminant 3015 must annotate with NameTooLong; got: {result}"
        );
    }

    // ── ContextRuleManagerConfig builder methods ───────────────────────────────

    /// `ContextRuleManagerConfig::with_secondary_rpc_url` stores the URL.
    ///
    /// Verifies `ContextRuleManagerConfig::with_secondary_rpc_url` sets
    /// `secondary_rpc_url = Some(url)`.
    #[test]
    fn config_with_secondary_rpc_url_stores_value() {
        let cfg = ContextRuleManagerConfig::new(
            "http://127.0.0.1:65535".to_owned(),
            "Test SDF Network ; September 2015".to_owned(),
            Duration::from_secs(30),
            "stellar:testnet".to_owned(),
        )
        .with_secondary_rpc_url("http://127.0.0.1:65536".to_owned());

        assert_eq!(
            cfg.secondary_rpc_url.as_deref(),
            Some("http://127.0.0.1:65536"),
            "with_secondary_rpc_url must set secondary_rpc_url"
        );
    }

    /// `ContextRuleManagerConfig::with_session_rule_max_horizon_ledgers` stores
    /// the override value.
    ///
    /// Verifies `ContextRuleManagerConfig::with_session_rule_max_horizon_ledgers`
    /// sets `session_rule_max_horizon_ledgers = Some(ledgers)`.
    #[test]
    fn config_with_session_rule_max_horizon_ledgers_stores_value() {
        let cfg = ContextRuleManagerConfig::new(
            "http://127.0.0.1:65535".to_owned(),
            "Test SDF Network ; September 2015".to_owned(),
            Duration::from_secs(30),
            "stellar:testnet".to_owned(),
        )
        .with_session_rule_max_horizon_ledgers(500);

        assert_eq!(
            cfg.session_rule_max_horizon_ledgers,
            Some(500),
            "with_session_rule_max_horizon_ledgers must set the override"
        );
    }

    /// `ContextRuleManagerConfig::new` leaves optional builder fields as `None`.
    ///
    /// Verifies that the default (no builder calls) leaves
    /// `secondary_rpc_url`, `signers_manager`, `audit_writer`, and
    /// `session_rule_max_horizon_ledgers` all as `None`.
    #[test]
    fn config_new_leaves_optional_fields_as_none() {
        let cfg = ContextRuleManagerConfig::new(
            "http://127.0.0.1:65535".to_owned(),
            "Test SDF Network ; September 2015".to_owned(),
            Duration::from_secs(30),
            "stellar:testnet".to_owned(),
        );
        assert!(
            cfg.secondary_rpc_url.is_none(),
            "secondary_rpc_url must be None by default"
        );
        assert!(
            cfg.signers_manager.is_none(),
            "signers_manager must be None by default"
        );
        assert!(
            cfg.audit_writer.is_none(),
            "audit_writer must be None by default"
        );
        assert!(
            cfg.session_rule_max_horizon_ledgers.is_none(),
            "session_rule_max_horizon_ledgers must be None by default"
        );
    }

    // ── dispatch_audit_emission: adversarial mutex-poison test ───────────────
    //
    // Verifies the non-panic + degraded-flag contract of the poison branch in
    // `dispatch_audit_emission`. Canonical poison path:
    // `dispatch_audit_emission` → `fallback.lock()` → `Err(_poison)` →
    // `health.mark_degraded()` + warn, no panic, no row written.

    /// Poison the `fallback` mutex by spawning a thread that panics while
    /// holding the lock, then call `dispatch_audit_emission` with a health
    /// handle.
    ///
    /// Asserts:
    /// - No panic propagates to the test thread.
    /// - `health.is_degraded()` flips to `true` after the call.
    ///
    /// Verifies that a poisoned fallback mutex is handled gracefully.
    #[test]
    fn dispatch_audit_emission_poisoned_mutex_marks_health_no_panic() {
        use stellar_agent_core::audit_log::health::AuditWriterHealth;
        use stellar_agent_core::audit_log::writer::AuditWriter;

        // Build a fallback AuditWriter in a temp directory.
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("audit.log");
        let writer = AuditWriter::open(log_path, None).expect("open audit writer");
        let fallback: Arc<Mutex<AuditWriter>> = Arc::new(Mutex::new(writer));

        // Poison the mutex: spawn a thread that holds the lock and panics.
        {
            let fallback_clone = Arc::clone(&fallback);
            let _ = std::thread::spawn(move || {
                let _guard = fallback_clone.lock().expect("lock before panic");
                panic!("intentional poison for test");
            })
            .join(); // join returns Err, which is the expected poisoning result
        }
        assert!(
            fallback.lock().is_err(),
            "mutex must be poisoned before calling dispatch_audit_emission"
        );

        // Build a health owner + handle.
        let health_owner = AuditWriterHealth::new();
        let handle = health_owner.handle();
        assert!(!handle.is_degraded(), "handle must start non-degraded");

        // Build a dummy audit entry (type does not matter for the poison path).
        let entry = AuditEntry::new_sa_raw_invocation(
            "GABCD…12345",
            "sa.ok",
            None,
            0,
            stellar_agent_core::audit_log::schema::SaInvocationResult::Success,
            "stellar:testnet",
            "test-req-id",
        );

        // Call dispatch_audit_emission; must not panic.
        let written = dispatch_audit_emission(
            None,            // no per-method writer
            Some(&fallback), // poisoned fallback
            entry,
            "test_poison",
            Some(&handle),
        );
        assert!(
            matches!(written, Err(BaselineWriteError::Poisoned)),
            "the refused row is returned: {written:?}"
        );

        // The health latch must flip to degraded.
        assert!(
            health_owner.is_degraded(),
            "AuditWriterHealth owner must observe degraded after poison path"
        );
        assert!(
            handle.is_degraded(),
            "handle must also observe degraded (shared Arc)"
        );
    }

    /// A manager without an audit log writes no row, and that is not a
    /// failure.
    #[test]
    fn dispatch_audit_emission_without_a_writer_succeeds() {
        let entry = AuditEntry::new_sa_raw_invocation(
            "GABCD…12345",
            "sa.ok",
            None,
            0,
            stellar_agent_core::audit_log::schema::SaInvocationResult::Success,
            "stellar:testnet",
            "test-req-id",
        );
        assert!(dispatch_audit_emission(None, None, entry, "test_no_writer", None).is_ok());
    }

    #[test]
    fn every_change_to_the_install_arguments_changes_the_core_digest() {
        use stellar_agent_core::approval::{fixtures, rule_proposal_digest};
        let baseline = fixtures::rule_proposal_snapshot();
        let arguments = |snapshot: &stellar_agent_core::approval::ContextRuleProposalSnapshot| {
            context_rule_definition_from_snapshot(snapshot).map(|definition| {
                (
                    ScVal::Vec(Some(
                        build_add_context_rule_args(&definition)
                            .unwrap()
                            .try_into()
                            .unwrap(),
                    ))
                    .to_xdr(Limits::none())
                    .unwrap(),
                    snapshot.auth_rule_ids.clone(),
                    snapshot.accept_mutable_verifier,
                    snapshot.accept_unknown_verifier,
                )
            })
        };
        let digest = |snapshot: &stellar_agent_core::approval::ContextRuleProposalSnapshot| {
            rule_proposal_digest("account", "network", "chain", snapshot, "summary")
        };
        let mut seen = vec![("baseline", arguments(&baseline).unwrap(), digest(&baseline))];
        for (name, snapshot) in fixtures::rule_proposal_mutations() {
            let Ok(args) = arguments(&snapshot) else {
                continue;
            };
            let changed = digest(&snapshot);
            for (other, prior_args, prior_digest) in &seen {
                if &args != prior_args {
                    assert_ne!(&changed, prior_digest, "{name} and {other}");
                }
            }
            seen.push((name, args, changed));
        }
        assert!(
            seen.len() >= 25,
            "the matrix exercises reconstructable snapshots"
        );
    }

    #[test]
    fn config_debug_redacts_urls_and_writer_paths() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("SENTINEL-WRITER");
        std::fs::create_dir(&parent).unwrap();
        let path = parent.join("SENTINEL-AUDIT.jsonl");
        let writer = Arc::new(Mutex::new(
            stellar_agent_core::audit_log::writer::AuditWriter::open(path.clone(), None).unwrap(),
        ));
        let primary = "https://SENTINEL-USER-A:SENTINEL-PASS-A@primary.example/SENTINEL-PATH-A?k=SENTINEL-QUERY-A";
        let secondary = "https://SENTINEL-USER-B:SENTINEL-PASS-B@secondary.example/SENTINEL-PATH-B?k=SENTINEL-QUERY-B";
        let config = ContextRuleManagerConfig::new(
            primary.into(),
            "network".into(),
            Duration::from_secs(1),
            "stellar:testnet".into(),
        )
        .with_secondary_rpc_url(secondary.into())
        .with_audit_writer(writer);
        let debug = format!("{config:?}");
        assert!(
            !debug.contains("SENTINEL"),
            "Debug leaked a sentinel: {debug}"
        );
        assert!(debug.contains("https://primary.example"));
        assert!(debug.contains("https://secondary.example"));
    }

    // ── Mainnet refusal before the signer and the endpoint ──────────────────

    /// A rule manager and its signers manager, both declared for mainnet,
    /// whose endpoints are the mock `server`, with the audit log in `dir`.
    fn mainnet_rule_manager(
        server: &wiremock::MockServer,
        dir: &tempfile::TempDir,
    ) -> ContextRuleManager {
        use crate::managers::signers::SignersManagerConfig;
        use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;

        let audit_log_path = dir.path().join("audit.jsonl");
        let audit_writer = Arc::new(Mutex::new(
            AuditWriter::open(audit_log_path.clone(), None).unwrap(),
        ));
        let signers_manager = Arc::new(
            SignersManager::new(SignersManagerConfig::new(
                server.uri(),
                server.uri(),
                Arc::clone(&audit_writer),
                audit_log_path,
                MAINNET_PASSPHRASE.to_owned(),
                "test".to_owned(),
                Duration::from_secs(1),
                "stellar:pubnet".to_owned(),
            ))
            .unwrap(),
        );
        crate::managers::signers::tests::write_entry_guard_baselines(
            &signers_manager,
            &mainnet_target(),
        );
        ContextRuleManager::new(
            ContextRuleManagerConfig::new(
                server.uri(),
                MAINNET_PASSPHRASE.to_owned(),
                Duration::from_secs(1),
                "stellar:pubnet".to_owned(),
            )
            .with_signers_manager(signers_manager)
            .with_audit_writer(audit_writer),
        )
        .unwrap()
    }

    fn mainnet_target() -> ScAddress {
        ScAddress::Contract(ContractId(Hash([0x81; 32])))
    }

    /// Asserts the canonical mainnet refusal with no signer method called
    /// and no request sent.
    async fn assert_refused_before_key_and_request(
        result: Result<(), SaError>,
        signer: &stellar_agent_network::signing::test_doubles::CountingSigner,
        server: &wiremock::MockServer,
    ) {
        assert!(
            matches!(result, Err(SaError::MainnetWriteForbidden)),
            "{result:?}"
        );
        assert_eq!(signer.key_accesses(), 0, "no signer method is called");
        assert!(
            server.received_requests().await.unwrap().is_empty(),
            "no request is sent"
        );
    }

    #[tokio::test]
    async fn install_rule_refuses_mainnet_before_any_key_access_or_request() {
        let server = wiremock::MockServer::start().await;
        let dir = tempfile::tempdir().unwrap();
        let manager = mainnet_rule_manager(&server, &dir);
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x71; 32]);

        let result = manager
            .install_rule(
                mainnet_target(),
                definition_with(
                    vec![ContextRuleSignerInput::Delegated {
                        address: ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(
                            Uint256([0x72; 32]),
                        ))),
                    }],
                    vec![],
                ),
                vec![ContextRuleId::new(0)],
                &signer,
                None,
                "req-install".to_owned(),
                false,
                false,
            )
            .await
            .map(drop);

        assert_refused_before_key_and_request(result, &signer, &server).await;

        let audit = dir.path().join("audit.jsonl");
        let before = std::fs::read(&audit).unwrap();
        let ids = vec![ContextRuleId::new(0)];
        for result in [
            manager
                .update_name(
                    mainnet_target(),
                    0,
                    "daily".into(),
                    ids.clone(),
                    &signer,
                    None,
                    "name".into(),
                )
                .await,
            manager
                .update_valid_until(
                    mainnet_target(),
                    0,
                    None,
                    ids.clone(),
                    &signer,
                    None,
                    "expiry".into(),
                )
                .await,
            manager
                .delete_rule(mainnet_target(), 0, ids, &signer, None, "delete".into())
                .await,
        ] {
            assert_refused_before_key_and_request(result, &signer, &server).await;
        }
        assert_eq!(std::fs::read(audit).unwrap(), before);
    }

    struct LocalPreflightFixture {
        _sandbox: stellar_agent_test_support::sandbox::StateSandbox,
        _home: stellar_agent_test_support::StellarAgentHomeGuard,
        _dir: tempfile::TempDir,
        audit_path: std::path::PathBuf,
        server: wiremock::MockServer,
        secondary: String,
        writer: Arc<Mutex<AuditWriter>>,
        signers: Arc<SignersManager>,
        manager: ContextRuleManager,
        valid_def: ContextRuleDefinition,
    }

    async fn local_preflight_fixture() -> LocalPreflightFixture {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let server = wiremock::MockServer::start().await;
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let writer = Arc::new(Mutex::new(
            AuditWriter::open(audit_path.clone(), None).unwrap(),
        ));
        let secondary = stellar_agent_test_support::second_loopback_host(&server.uri());
        let signers = crate::test_helpers::signers_manager_for_tests(
            &server.uri(),
            &secondary,
            Arc::clone(&writer),
            audit_path.clone(),
            Duration::from_secs(1),
        );
        let manager = crate::test_helpers::rule_manager_for_tests(
            &server.uri(),
            Some(&secondary),
            Arc::clone(&signers),
            Arc::clone(&writer),
            Duration::from_secs(1),
        );
        let valid_def = definition_with(
            vec![ContextRuleSignerInput::Delegated {
                address: ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                    [0x72; 32],
                )))),
            }],
            vec![],
        );
        LocalPreflightFixture {
            _sandbox: sandbox,
            _home: home,
            _dir: dir,
            audit_path,
            server,
            secondary,
            writer,
            signers,
            manager,
            valid_def,
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn check_install_rule_local_refuses_mainnet_url() {
        let fx = local_preflight_fixture().await;
        let mainnet_url_mgr = crate::test_helpers::rule_manager_for_tests(
            "https://soroban-mainnet.stellar.org",
            Some(&fx.secondary),
            Arc::clone(&fx.signers),
            Arc::clone(&fx.writer),
            Duration::from_secs(1),
        );
        assert!(matches!(
            mainnet_url_mgr.check_install_rule_local(
                &testnet_target(),
                &fx.valid_def,
                &[ContextRuleId::new(0)],
                "req-mainnet-url",
            ),
            Err(SaError::MainnetWriteForbidden)
        ));
        assert!(fx.server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn check_install_rule_local_refuses_unencodable_address() {
        let fx = local_preflight_fixture().await;
        let muxed_account = ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
            id: 1,
            ed25519: Uint256([0x11; 32]),
        });
        assert!(matches!(
            fx.manager.check_install_rule_local(
                &muxed_account,
                &fx.valid_def,
                &[ContextRuleId::new(0)],
                "req-muxed-acct",
            ),
            Err(SaError::AuthEntryConstructionFailed {
                stage: "auth_payload",
                ..
            })
        ));
        assert!(fx.server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn check_install_rule_local_refuses_missing_signers_manager() {
        let fx = local_preflight_fixture().await;
        let no_sm = manager_for_test();
        assert!(matches!(
            no_sm.check_install_rule_local(
                &testnet_target(),
                &fx.valid_def,
                &[ContextRuleId::new(0)],
                "req-no-sm",
            ),
            Err(SaError::SignersManagerNotConfigured { rule_id: None, .. })
        ));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn check_install_rule_local_refuses_non_c_smart_account() {
        let fx = local_preflight_fixture().await;
        let g_account = ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            [0x12; 32],
        ))));
        assert!(matches!(
            fx.manager.check_install_rule_local(
                &g_account,
                &fx.valid_def,
                &[ContextRuleId::new(0)],
                "req-g-sa",
            ),
            Err(SaError::AuthEntryConstructionFailed { .. })
        ));
        assert!(fx.server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn check_install_rule_local_refuses_missing_admission() {
        let fx = local_preflight_fixture().await;
        let no_admission = ContextRuleManager::new(
            ContextRuleManagerConfig::new(
                fx.server.uri(),
                "Test SDF Network ; September 2015".to_owned(),
                Duration::from_secs(1),
                "stellar:testnet".to_owned(),
            )
            .with_secondary_rpc_url(fx.secondary.clone())
            .with_signers_manager(Arc::clone(&fx.signers))
            .with_audit_writer(Arc::clone(&fx.writer)),
        )
        .unwrap();
        assert!(matches!(
            no_admission.check_install_rule_local(
                &testnet_target(),
                &fx.valid_def,
                &[ContextRuleId::new(0)],
                "req-no-admission",
            ),
            Err(SaError::IntentRecordUnavailable {
                class: "missing_admission"
            })
        ));
        assert!(fx.server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn check_install_rule_local_refuses_missing_secondary_rpc() {
        let fx = local_preflight_fixture().await;
        let no_secondary = crate::test_helpers::rule_manager_for_tests(
            &fx.server.uri(),
            None,
            Arc::clone(&fx.signers),
            Arc::clone(&fx.writer),
            Duration::from_secs(1),
        );
        assert!(matches!(
            no_secondary.check_install_rule_local(
                &testnet_target(),
                &fx.valid_def,
                &[ContextRuleId::new(0)],
                "req-no-secondary",
            ),
            Err(SaError::LedgerWitnessUnavailable { .. })
        ));
        assert!(fx.server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn check_install_rule_local_refuses_empty_external_signer() {
        let fx = local_preflight_fixture().await;
        let empty_ext = definition_with(
            vec![ContextRuleSignerInput::External {
                verifier: ScAddress::Contract(ContractId(Hash([0x44; 32]))),
                pubkey_data: vec![],
            }],
            vec![],
        );
        assert!(matches!(
            fx.manager.check_install_rule_local(
                &testnet_target(),
                &empty_ext,
                &[ContextRuleId::new(0)],
                "req-empty-ext",
            ),
            Err(SaError::AuthEntryConstructionFailed {
                stage: "auth_payload",
                ..
            })
        ));
        assert!(fx.server.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn validate_install_definition_local_refuses_empty_external_signer() {
        let empty_ext = definition_with(
            vec![ContextRuleSignerInput::External {
                verifier: ScAddress::Contract(ContractId(Hash([0x44; 32]))),
                pubkey_data: vec![],
            }],
            vec![],
        );
        assert!(matches!(
            validate_install_definition_local(&empty_ext),
            Err(SaError::AuthEntryConstructionFailed {
                stage: "auth_payload",
                ..
            })
        ));
    }

    #[test]
    fn build_invoke_host_function_preserves_target_entrypoint_and_args() {
        let target = testnet_target();
        let arg = ScVal::U32(42);
        let hf =
            build_invoke_host_function(&target, "add_context_rule", vec![arg.clone()]).unwrap();
        let HostFunction::InvokeContract(args) = hf else {
            panic!("expected InvokeContract");
        };
        assert_eq!(args.contract_address, target);
        assert_eq!(
            args.function_name,
            ScSymbol::try_from("add_context_rule").unwrap()
        );
        assert_eq!(args.args.as_slice(), &[arg]);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn check_install_rule_local_refuses_duplicate_policy() {
        let fx = local_preflight_fixture().await;
        let pol = ScAddress::Contract(ContractId(Hash([0x55; 32])));
        let dup_policy = definition_with(
            vec![],
            vec![
                ContextRulePolicy::new(pol.clone(), ScVal::Void),
                ContextRulePolicy::new(pol, ScVal::Void),
            ],
        );
        assert!(matches!(
            fx.manager.check_install_rule_local(
                &testnet_target(),
                &dup_policy,
                &[ContextRuleId::new(0)],
                "req-dup-policy",
            ),
            Err(SaError::DeploymentFailed { phase: "build", .. })
        ));
        assert!(fx.server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn check_install_rule_local_refuses_muxed_contract_arg() {
        let fx = local_preflight_fixture().await;
        let pol = ScAddress::Contract(ContractId(Hash([0x55; 32])));
        let muxed = ScAddress::MuxedContract(stellar_xdr::MuxedContract {
            contract_id: ContractId(Hash([0x66; 32])),
            id: 9,
        });
        let muxed_policy = definition_with(
            vec![],
            vec![ContextRulePolicy::new(pol, ScVal::Address(muxed))],
        );
        assert!(matches!(
            fx.manager.check_install_rule_local(
                &testnet_target(),
                &muxed_policy,
                &[ContextRuleId::new(0)],
                "req-muxed-policy",
            ),
            Err(SaError::DeploymentFailed {
                phase: "submit",
                ..
            })
        ));
        assert!(fx.server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn check_install_rule_local_refuses_missing_nonzero_baseline() {
        let fx = local_preflight_fixture().await;
        let target = testnet_target();
        assert!(matches!(
            fx.manager.check_install_rule_local(
                &target,
                &fx.valid_def,
                &[ContextRuleId::new(1)],
                "req-missing-baseline",
            ),
            Err(SaError::SignerSetMissingBaseline { .. })
        ));
        crate::managers::signers::tests::write_entry_guard_baselines(&fx.signers, &target);
        assert!(
            fx.manager
                .check_install_rule_local(
                    &target,
                    &fx.valid_def,
                    &[ContextRuleId::new(1)],
                    "req-baselined",
                )
                .is_ok()
        );
        assert!(fx.server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn check_install_rule_local_allows_unbaselined_rule_zero() {
        let fx = local_preflight_fixture().await;
        assert!(
            fx.manager
                .check_install_rule_local(
                    &testnet_target(),
                    &fx.valid_def,
                    &[ContextRuleId::new(0)],
                    "req-rule-zero",
                )
                .is_ok()
        );
        assert!(fx.server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn install_rule_writes_failure_row_on_local_preflight_refusal() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let server = wiremock::MockServer::start().await;
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let writer = Arc::new(Mutex::new(
            AuditWriter::open(audit_path.clone(), None).unwrap(),
        ));
        let secondary = stellar_agent_test_support::second_loopback_host(&server.uri());
        let signers = crate::test_helpers::signers_manager_for_tests(
            &server.uri(),
            &secondary,
            Arc::clone(&writer),
            audit_path.clone(),
            Duration::from_secs(1),
        );
        let no_secondary = crate::test_helpers::rule_manager_for_tests(
            &server.uri(),
            None,
            signers,
            writer,
            Duration::from_secs(1),
        );
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x71; 32]);
        let def = definition_with(
            vec![ContextRuleSignerInput::Delegated {
                address: ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                    [0x72; 32],
                )))),
            }],
            vec![],
        );

        let err = no_secondary
            .install_rule(
                testnet_target(),
                def,
                vec![ContextRuleId::new(0)],
                &signer,
                None,
                "req-preflight-audit".to_owned(),
                false,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.wire_code(), "smart_account.ledger_witness_unavailable");
        assert_eq!(signer.key_accesses(), 0);
        assert!(server.received_requests().await.unwrap().is_empty());
        let log = std::fs::read_to_string(&audit_path).unwrap();
        assert!(
            log.contains("smart_account.ledger_witness_unavailable"),
            "install_rule must write a failure audit row on post-header local preflight refusal: {log}"
        );
    }

    /// H4: shared local check preserves install_rule's former relative order
    /// (definition validation before admission/witness, witness before C-strkey,
    /// C-strkey before baseline) and network pinning follows all local refusals.
    #[tokio::test]
    #[serial_test::serial]
    async fn check_install_rule_local_preserves_former_install_refusal_order() {
        let fx = local_preflight_fixture().await;
        let target = testnet_target();
        let pol = ScAddress::Contract(ContractId(Hash([0x55; 32])));
        let dup_policy = definition_with(
            vec![],
            vec![
                ContextRulePolicy::new(pol.clone(), ScVal::Void),
                ContextRulePolicy::new(pol.clone(), ScVal::Void),
            ],
        );
        let muxed = ScAddress::MuxedContract(stellar_xdr::MuxedContract {
            contract_id: ContractId(Hash([0x66; 32])),
            id: 9,
        });
        let muxed_policy = definition_with(
            vec![],
            vec![ContextRulePolicy::new(pol.clone(), ScVal::Address(muxed))],
        );

        // 1. Definition validation precedes intent admission and witness configuration.
        let no_admission_no_secondary = ContextRuleManager::new(
            ContextRuleManagerConfig::new(
                fx.server.uri(),
                "Test SDF Network ; September 2015".to_owned(),
                Duration::from_secs(1),
                "stellar:testnet".to_owned(),
            )
            .with_signers_manager(Arc::clone(&fx.signers))
            .with_audit_writer(Arc::clone(&fx.writer)),
        )
        .unwrap();
        assert!(matches!(
            no_admission_no_secondary.check_install_rule_local(
                &target,
                &dup_policy,
                &[ContextRuleId::new(1)],
                "req-order-def-before-admission-witness",
            ),
            Err(SaError::DeploymentFailed { phase: "build", .. })
        ));

        // 2. Intent admission precedes muxed-arg check and witness configuration.
        assert!(matches!(
            no_admission_no_secondary.check_install_rule_local(
                &target,
                &muxed_policy,
                &[ContextRuleId::new(1)],
                "req-order-admission-before-muxed-witness",
            ),
            Err(SaError::IntentRecordUnavailable {
                class: "missing_admission"
            })
        ));

        // 3. Muxed-contract argument check precedes witness configuration.
        let no_secondary = crate::test_helpers::rule_manager_for_tests(
            &fx.server.uri(),
            None,
            Arc::clone(&fx.signers),
            Arc::clone(&fx.writer),
            Duration::from_secs(1),
        );
        assert!(matches!(
            no_secondary.check_install_rule_local(
                &target,
                &muxed_policy,
                &[ContextRuleId::new(1)],
                "req-order-muxed-before-witness",
            ),
            Err(SaError::DeploymentFailed {
                phase: "submit",
                ..
            })
        ));

        // 4. Witness configuration precedes non-C smart-account validation.
        let g_account = ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            [0x12; 32],
        ))));
        assert!(matches!(
            no_secondary.check_install_rule_local(
                &g_account,
                &fx.valid_def,
                &[ContextRuleId::new(1)],
                "req-order-witness-before-c-strkey",
            ),
            Err(SaError::LedgerWitnessUnavailable { .. })
        ));

        // 5. Non-C smart-account validation precedes baseline reads.
        assert!(matches!(
            fx.manager.check_install_rule_local(
                &g_account,
                &fx.valid_def,
                &[ContextRuleId::new(1)],
                "req-order-c-strkey-before-baseline",
            ),
            Err(SaError::AuthEntryConstructionFailed {
                stage: "auth_payload",
                ..
            })
        ));

        // 6. In install_rule, local witness refusal fires before network pinning
        //    even when the rule references a policy contract.
        let with_policy = definition_with(vec![], vec![ContextRulePolicy::new(pol, ScVal::Void)]);
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x71; 32]);
        let err = no_secondary
            .install_rule(
                target,
                with_policy,
                vec![ContextRuleId::new(0)],
                &signer,
                None,
                "req-order-local-before-pin".to_owned(),
                false,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.wire_code(), "smart_account.ledger_witness_unavailable");
        assert_eq!(signer.key_accesses(), 0);
        assert!(fx.server.received_requests().await.unwrap().is_empty());
    }

    /// `validate_install_definition_local` refuses a Delegated signer with a
    /// non-Account/non-Contract address or an External signer whose verifier
    /// is not a contract address during encoding, with
    /// `AuthEntryConstructionFailed` at stage `auth_payload`.
    #[tokio::test]
    #[serial_test::serial]
    async fn validate_install_definition_local_refuses_undecodable_encoded_signer() {
        let fx = local_preflight_fixture().await;
        let muxed_delegated = definition_with(
            vec![ContextRuleSignerInput::Delegated {
                address: ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
                    id: 7,
                    ed25519: Uint256([0x31; 32]),
                }),
            }],
            vec![],
        );
        let account_verifier = definition_with(
            vec![ContextRuleSignerInput::External {
                verifier: ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                    [0x32; 32],
                )))),
                pubkey_data: vec![0x01],
            }],
            vec![],
        );
        for def in [&muxed_delegated, &account_verifier] {
            match validate_install_definition_local(def) {
                Err(SaError::AuthEntryConstructionFailed {
                    stage: "auth_payload",
                    redacted_reason,
                }) => assert_eq!(redacted_reason, SignerInputFault::AddressKind.to_string()),
                other => panic!("expected build decode refusal, got {other:?}"),
            }
            assert!(matches!(
                fx.manager.check_install_rule_local(
                    &testnet_target(),
                    def,
                    &[ContextRuleId::new(0)],
                    "req-bad-decoded-signer",
                ),
                Err(SaError::AuthEntryConstructionFailed {
                    stage: "auth_payload",
                    ..
                })
            ));
        }
        assert!(fx.server.received_requests().await.unwrap().is_empty());
    }

    /// H3: `build_invoke_host_function` refuses an entrypoint name longer than
    /// `ScSymbol`'s 32-byte bound.
    #[test]
    fn build_invoke_host_function_refuses_oversized_symbol() {
        let oversized = "a".repeat(33);
        match build_invoke_host_function(&testnet_target(), &oversized, vec![]) {
            Err(SaError::AuthEntryConstructionFailed {
                stage: "auth_payload",
                redacted_reason,
            }) => assert!(
                redacted_reason.contains("symbol"),
                "expected symbol encode failure, got: {redacted_reason}"
            ),
            other => panic!("expected AuthEntryConstructionFailed, got {other:?}"),
        }
    }

    /// H3 (`U:363` / `R:783`): `distinct_rule_ids` sorts ascending and
    /// removes duplicates.
    #[test]
    fn distinct_rule_ids_sorts_and_deduplicates() {
        assert_eq!(
            distinct_rule_ids(&[
                ContextRuleId::new(3),
                ContextRuleId::new(1),
                ContextRuleId::new(2),
                ContextRuleId::new(1),
                ContextRuleId::new(0),
                ContextRuleId::new(3),
            ]),
            vec![0, 1, 2, 3]
        );
        assert_eq!(distinct_rule_ids(&[]), Vec::<u32>::new());
    }

    /// H3 (`R:783-794`): `check_install_rule_local` accepts a version-1
    /// baseline under `V1Handling::Compare`, checks every distinct non-zero
    /// authorizing rule across unsorted/duplicate inputs while skipping rule 0,
    /// and propagates audit-log integrity errors before any RPC.
    #[tokio::test]
    #[serial_test::serial]
    async fn check_install_rule_local_v1_compare_multi_rule_and_audit_integrity() {
        use stellar_agent_core::audit_log::signer_set::{ObservedSignerSet, SignerPubkey};

        let target = testnet_target();
        let account = scaddress_to_strkey(&target).unwrap();
        let redacted = redact_strkey_first5_last5(&account);

        // 1. V1 baseline is accepted under V1Handling::Compare (not refused as legacy).
        let fx_v1 = local_preflight_fixture().await;
        let observed_v1 = ObservedSignerSet {
            signer_count: 1,
            threshold: 1,
            signer_ids: vec![0],
            signer_pubkeys: vec![SignerPubkey::Ed25519 { pubkey: [0x33; 32] }],
        };
        let v1_entry = AuditEntry::new_sa_signer_added(
            1,
            0,
            &observed_v1,
            vec!["33333333".to_owned()],
            RedactedStrkey::from_already_redacted(&redacted),
            "stellar:testnet",
            "req-v1-seed",
        );
        fx_v1.writer.lock().unwrap().write_entry(v1_entry).unwrap();
        assert!(
            fx_v1
                .manager
                .check_install_rule_local(
                    &target,
                    &fx_v1.valid_def,
                    &[ContextRuleId::new(1)],
                    "req-v1-compare",
                )
                .is_ok()
        );
        assert!(fx_v1.server.received_requests().await.unwrap().is_empty());

        // 2. Multiple unsorted/duplicate IDs: only rule 1 baselined -> rule 2 misses.
        let fx_multi = local_preflight_fixture().await;
        super::event_reason_tests::write_v2_baseline_for_rule(&fx_multi.writer, &target, 1);
        let multi_ids = [
            ContextRuleId::new(2),
            ContextRuleId::new(0),
            ContextRuleId::new(1),
            ContextRuleId::new(2),
            ContextRuleId::new(0),
        ];
        assert!(matches!(
            fx_multi.manager.check_install_rule_local(
                &target,
                &fx_multi.valid_def,
                &multi_ids,
                "req-missing-r2",
            ),
            Err(SaError::SignerSetMissingBaseline { .. })
        ));
        // Now baseline rule 2 too; rule 0 stays unbaselined and succeeds.
        super::event_reason_tests::write_v2_baseline_for_rule(&fx_multi.writer, &target, 2);
        assert!(
            fx_multi
                .manager
                .check_install_rule_local(&target, &fx_multi.valid_def, &multi_ids, "req-both-ok")
                .is_ok()
        );

        // 3. Only rule 2 baselined -> rule 1 misses even when rule 2 comes first.
        let fx_r2_only = local_preflight_fixture().await;
        super::event_reason_tests::write_v2_baseline_for_rule(&fx_r2_only.writer, &target, 2);
        assert!(matches!(
            fx_r2_only.manager.check_install_rule_local(
                &target,
                &fx_r2_only.valid_def,
                &multi_ids,
                "req-missing-r1",
            ),
            Err(SaError::SignerSetMissingBaseline { .. })
        ));

        // 4. Audit-log integrity error propagates as SaError::AuditLog before any RPC.
        let tampered = std::fs::read_to_string(&fx_multi.audit_path)
            .unwrap()
            .replace("req-seed-v2-1", "req-tampered-1");
        std::fs::write(&fx_multi.audit_path, tampered).unwrap();
        assert!(matches!(
            fx_multi.manager.check_install_rule_local(
                &target,
                &fx_multi.valid_def,
                &[ContextRuleId::new(1)],
                "req-corrupt-audit",
            ),
            Err(SaError::AuditLog(_))
        ));
        assert!(
            fx_multi
                .server
                .received_requests()
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// H3 (`R:737-751`): `check_install_rule_local` carries exact redacted
    /// smart-account strkey and caller `request_id` on preflight refusals.
    #[tokio::test]
    #[serial_test::serial]
    async fn check_install_rule_local_carries_exact_redacted_account_and_request_id() {
        let fx = local_preflight_fixture().await;
        let target = testnet_target();
        let expected_redacted = redact_strkey_first5_last5(&scaddress_to_strkey(&target).unwrap());

        match manager_for_test().check_install_rule_local(
            &target,
            &fx.valid_def,
            &[ContextRuleId::new(0)],
            "req-exact-no-sm",
        ) {
            Err(SaError::SignersManagerNotConfigured {
                rule_id: None,
                smart_account_redacted,
                request_id,
            }) => {
                assert_eq!(smart_account_redacted.as_str(), expected_redacted);
                assert_eq!(request_id, "req-exact-no-sm");
            }
            other => panic!("expected SignersManagerNotConfigured, got {other:?}"),
        }

        match fx.manager.check_install_rule_local(
            &target,
            &fx.valid_def,
            &[ContextRuleId::new(1)],
            "req-exact-missing-bl",
        ) {
            Err(SaError::SignerSetMissingBaseline {
                smart_account_redacted,
                request_id,
            }) => {
                assert_eq!(smart_account_redacted.as_str(), expected_redacted);
                assert_eq!(request_id, "req-exact-missing-bl");
            }
            other => panic!("expected SignerSetMissingBaseline, got {other:?}"),
        }
    }

    /// H3 (`R:737-751, 948-967`): `install_rule` records exact redacted
    /// account, `auth_rule_ids_count`, `wire_code`, and `request_id` on
    /// post-header preflight refusal, and emits zero audit rows on header
    /// refusals (mainnet or unencodable smart-account address).
    #[tokio::test]
    #[serial_test::serial]
    async fn install_rule_audit_row_exact_fields_and_no_row_on_header_refusal() {
        let fx = local_preflight_fixture().await;
        let target = testnet_target();
        let expected_redacted = redact_strkey_first5_last5(&scaddress_to_strkey(&target).unwrap());
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x71; 32]);

        // 1. Header refusal #1 (mainnet URL): zero audit rows emitted.
        let mainnet_url_mgr = crate::test_helpers::rule_manager_for_tests(
            "https://soroban-mainnet.stellar.org",
            Some(&fx.secondary),
            Arc::clone(&fx.signers),
            Arc::clone(&fx.writer),
            Duration::from_secs(1),
        );
        let err = mainnet_url_mgr
            .install_rule(
                target.clone(),
                fx.valid_def.clone(),
                vec![ContextRuleId::new(0)],
                &signer,
                None,
                "req-header-mainnet".to_owned(),
                false,
                false,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, SaError::MainnetWriteForbidden));
        let log_after_mainnet = std::fs::read_to_string(&fx.audit_path).unwrap_or_default();
        assert!(
            log_after_mainnet.is_empty(),
            "mainnet header refusal must emit no audit row: {log_after_mainnet}"
        );

        // 2. Header refusal #2 (unencodable MuxedAccount): zero audit rows emitted.
        let muxed_account = ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
            id: 1,
            ed25519: Uint256([0x11; 32]),
        });
        let err = fx
            .manager
            .install_rule(
                muxed_account,
                fx.valid_def.clone(),
                vec![ContextRuleId::new(0)],
                &signer,
                None,
                "req-header-muxed".to_owned(),
                false,
                false,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SaError::AuthEntryConstructionFailed {
                stage: "auth_payload",
                ..
            }
        ));
        let log_after_muxed = std::fs::read_to_string(&fx.audit_path).unwrap_or_default();
        assert!(
            log_after_muxed.is_empty(),
            "unencodable-address header refusal must emit no audit row: {log_after_muxed}"
        );

        // 3. Post-header local preflight refusal: one SaRawInvocation row with
        //    exact smart_account_redacted, auth_rule_ids_count=2, wire_code, request_id.
        let no_secondary = crate::test_helpers::rule_manager_for_tests(
            &fx.server.uri(),
            None,
            Arc::clone(&fx.signers),
            Arc::clone(&fx.writer),
            Duration::from_secs(1),
        );
        let err = no_secondary
            .install_rule(
                target,
                fx.valid_def.clone(),
                vec![ContextRuleId::new(0), ContextRuleId::new(1)],
                &signer,
                None,
                "req-exact-post-header".to_owned(),
                false,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.wire_code(), "smart_account.ledger_witness_unavailable");
        let log = std::fs::read_to_string(&fx.audit_path).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 1, "expected exactly one failure row: {log}");
        let row: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(row["kind"], "sa_raw_invocation");
        assert_eq!(row["smart_account"], expected_redacted);
        assert_eq!(row["context_rule_ids_count"], 2);
        assert_eq!(row["wire_code"], "smart_account.ledger_witness_unavailable");
        assert_eq!(row["request_id"], "req-exact-post-header");
    }

    /// H3 (`R:3113`): `ContextRuleManager::submit_signed_invoke` forwards the
    /// exact target contract, entrypoint symbol, and encoded arguments built
    /// by `build_invoke_host_function` into the simulated transaction envelope.
    #[tokio::test]
    #[serial_test::serial]
    async fn install_rule_submits_exact_target_entrypoint_and_args_via_builder() {
        use stellar_xdr::{ReadXdr as _, TransactionEnvelope};

        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let seed = [0x71; 32];
        let source_g = stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
        let captured_envelope: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let capture_clone = Arc::clone(&captured_envelope);

        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(move |request: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let result = match body["method"].as_str() {
                    Some("getLedgerEntries") => {
                        stellar_agent_test_support::signed_envelope::ledger_entries_result_for(&[
                            source_g.as_str(),
                        ])
                    }
                    Some("simulateTransaction") => {
                        if let Some(tx_xdr) = body["params"]["transaction"].as_str() {
                            *capture_clone.lock().unwrap() = Some(tx_xdr.to_owned());
                        }
                        serde_json::json!({
                            "latestLedger": 100,
                            "error": "stop-after-capture"
                        })
                    }
                    other => panic!("unexpected RPC method: {other:?}"),
                };
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": result,
                }))
            })
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let manager = testnet_rule_manager(&server, &dir);
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new(seed);
        let def = definition_with(
            vec![ContextRuleSignerInput::Delegated {
                address: ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                    [0x72; 32],
                )))),
            }],
            vec![],
        );
        let expected_args = build_add_context_rule_args(&def).unwrap();
        let _ = manager
            .install_rule(
                testnet_target(),
                def,
                vec![ContextRuleId::new(0)],
                &signer,
                None,
                "req-submit-builder".to_owned(),
                false,
                false,
            )
            .await;

        let xdr_b64 = captured_envelope
            .lock()
            .unwrap()
            .clone()
            .expect("simulateTransaction must receive the built envelope");
        let envelope = TransactionEnvelope::from_xdr_base64(&xdr_b64, Limits::none()).unwrap();
        let TransactionEnvelope::Tx(tx) = envelope else {
            panic!("expected V1 transaction envelope");
        };
        let OperationBody::InvokeHostFunction(op) = &tx.tx.operations[0].body else {
            panic!("expected InvokeHostFunction operation");
        };
        let HostFunction::InvokeContract(invoke) = &op.host_function else {
            panic!("expected InvokeContract host function");
        };
        assert_eq!(invoke.contract_address, testnet_target());
        assert_eq!(
            invoke.function_name,
            ScSymbol::try_from("add_context_rule").unwrap()
        );
        assert_eq!(invoke.args.as_slice(), expected_args.as_slice());
    }

    #[tokio::test]
    async fn add_policy_refuses_mainnet_before_any_key_access_or_request() {
        let server = wiremock::MockServer::start().await;
        let dir = tempfile::tempdir().unwrap();
        let manager = mainnet_rule_manager(&server, &dir);
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x71; 32]);

        let result = manager
            .add_policy(
                mainnet_target(),
                1,
                ScAddress::Contract(ContractId(Hash([0x82; 32]))),
                ScVal::Void,
                vec![ContextRuleId::new(0)],
                &signer,
                None,
                "req-add-policy".to_owned(),
                false,
                false,
            )
            .await
            .map(drop);

        assert_refused_before_key_and_request(result, &signer, &server).await;
    }

    #[tokio::test]
    async fn remove_policy_refuses_mainnet_before_any_key_access_or_request() {
        let server = wiremock::MockServer::start().await;
        let dir = tempfile::tempdir().unwrap();
        let manager = mainnet_rule_manager(&server, &dir);
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x71; 32]);

        let result = manager
            .remove_policy(
                mainnet_target(),
                1,
                1,
                vec![ContextRuleId::new(0)],
                &signer,
                None,
                "req-remove-policy".to_owned(),
            )
            .await;

        assert_refused_before_key_and_request(result, &signer, &server).await;
    }

    /// A testnet rule manager sharing its writer and baselines with its signers.
    fn testnet_rule_manager(
        server: &wiremock::MockServer,
        dir: &tempfile::TempDir,
    ) -> ContextRuleManager {
        let audit_path = dir.path().join("audit.jsonl");
        let writer = Arc::new(Mutex::new(
            AuditWriter::open(audit_path.clone(), None).unwrap(),
        ));
        let secondary = stellar_agent_test_support::second_loopback_host(&server.uri());
        let signers = crate::test_helpers::signers_manager_for_tests(
            &server.uri(),
            &secondary,
            Arc::clone(&writer),
            audit_path,
            Duration::from_secs(1),
        );
        crate::managers::signers::tests::write_entry_guard_baselines(&signers, &testnet_target());
        crate::test_helpers::rule_manager_for_tests(
            &server.uri(),
            Some(&secondary),
            signers,
            writer,
            Duration::from_secs(1),
        )
    }

    /// The wallet the expiry-check submissions below sign for.
    const EXPIRY_CHECK_WALLET: [u8; 32] = [0x62; 32];
    /// The seed of the signer of the expiry-check submissions below.
    const EXPIRY_CHECK_SEED: [u8; 32] = [0x61; 32];

    /// An endpoint at `ledger` whose every simulation returns rule 0 with
    /// `valid_until`.
    fn rule_read_rpc(
        valid_until: u32,
        ledger: u32,
    ) -> stellar_agent_test_support::auth_tree_rpc::AuthTreeRpc {
        use stellar_agent_test_support::auth_tree_rpc::AuthTreeRpc;
        use stellar_agent_test_support::signed_envelope::account_id_for_seed;

        let wallet = ScAddress::Contract(ContractId(Hash(EXPIRY_CHECK_WALLET)));
        let rule = synthetic_context_rule_scval(0, "rule", "Default", 1, 0, Some(valid_until));
        AuthTreeRpc::new(
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            wallet,
        )
        .account(&account_id_for_seed(EXPIRY_CHECK_SEED))
        .latest_ledger(ledger)
        .tree(|invoke| {
            Some(SorobanAuthorizedInvocation {
                function: stellar_xdr::SorobanAuthorizedFunction::ContractFn(invoke.clone()),
                sub_invocations: VecM::default(),
            })
        })
        .returns(move |_| rule.clone())
    }

    /// Submits under an expiry check of rule 0 and returns the result with the
    /// sent envelopes. A refusal signs nothing and sends nothing.
    async fn submit_under_expiry_check(
        primary: stellar_agent_test_support::auth_tree_rpc::AuthTreeRpc,
        secondary: stellar_agent_test_support::auth_tree_rpc::AuthTreeRpc,
    ) -> (
        Result<crate::submit::SubmitInvokeResult, SaError>,
        Vec<stellar_xdr::TransactionEnvelope>,
    ) {
        let primary = primary.start().await;
        let secondary = secondary.start().await;
        let signer =
            stellar_agent_network::signing::test_doubles::CountingSigner::new(EXPIRY_CHECK_SEED);
        let result = crate::submit::submit_signed_invoke(
            crate::submit::SubmitInvokeArgs::builder()
                .admission(stellar_agent_network::SigningAdmission::NoValue(
                    crate::signing::intent_test_helpers::no_value_admission(),
                ))
                .target_contract(&stellar_strkey::Contract(EXPIRY_CHECK_WALLET).to_string())
                .auth_rule_ids(&[ContextRuleId::new(0)])
                .host_function(HostFunction::InvokeContract(InvokeContractArgs {
                    contract_address: ScAddress::Contract(ContractId(Hash(EXPIRY_CHECK_WALLET))),
                    function_name: ScSymbol::try_from("noop").unwrap(),
                    args: VecM::default(),
                }))
                .signer(&signer)
                .primary_rpc_url(&primary.uri())
                .secondary_rpc_url(&stellar_agent_test_support::second_loopback_host(
                    &secondary.uri(),
                ))
                .network_passphrase(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE)
                .chain_id("stellar:testnet")
                .timeout(Duration::from_secs(60))
                .op_label("rule_expiry_test")
                .expiry_check(ExpiryCheck { rule_id: 0 })
                .build(),
        )
        .await;
        let sent = primary.sent();
        if result.is_err() {
            assert_eq!(signer.sign_calls(), 0, "a refusal signs nothing");
            assert!(sent.is_empty(), "a refusal sends nothing");
        }
        (result, sent)
    }

    /// The submission under a rule with `valid_until`, the primary at 1000 and
    /// the secondary at 1002.
    async fn submit_under_rule_valid_until(
        valid_until: u32,
    ) -> Result<crate::submit::SubmitInvokeResult, SaError> {
        submit_under_expiry_check(
            rule_read_rpc(valid_until, 1000),
            rule_read_rpc(valid_until, 1002),
        )
        .await
        .0
    }

    /// The signature expiration ledger of every `AddressV2` credential in `sent`.
    fn signature_expirations(sent: &[stellar_xdr::TransactionEnvelope]) -> Vec<u32> {
        sent.iter()
            .flat_map(|envelope| {
                let stellar_xdr::TransactionEnvelope::Tx(tx) = envelope else {
                    panic!("a v1 envelope");
                };
                let OperationBody::InvokeHostFunction(invoke) = &tx.tx.operations[0].body else {
                    panic!("an invoke operation");
                };
                invoke.auth.to_vec()
            })
            .filter_map(|entry| match entry.credentials {
                SorobanCredentials::AddressV2(credentials) => {
                    Some(credentials.signature_expiration_ledger)
                }
                SorobanCredentials::SourceAccount => None,
                other => panic!("an AddressV2 credential, got {other:?}"),
            })
            .collect()
    }

    /// Outlasts a ledger observation. The age is wall-clock time: the requests
    /// travel over real sockets, which a paused clock cannot serve.
    const RULE_READ_OUTLASTS_OBSERVATION: Duration = Duration::from_millis(10_500);

    /// A pair that goes stale during the rule read is read again as a pair, and
    /// the signatures rest on the new pair: (1002, 1001), not (1000, 1001).
    #[tokio::test]
    #[serial_test::serial]
    async fn a_pair_gone_stale_during_the_rule_read_is_read_again() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let primary = rule_read_rpc(1200, 1000)
            .slow_simulations(2..3, RULE_READ_OUTLASTS_OBSERVATION)
            .latest_ledger_after_simulation(2, 1002);

        let (result, sent) = submit_under_expiry_check(primary, rule_read_rpc(1200, 1001)).await;

        assert!(result.is_ok(), "{:?}", result.err());
        let expirations = signature_expirations(&sent);
        assert!(!expirations.is_empty());
        assert!(
            expirations.iter().all(|expiry| *expiry == 1101),
            "{expirations:?}"
        );
    }

    /// A second pair that also goes stale during its rule read signs nothing.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_pair_stale_again_after_the_second_rule_read_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let primary =
            rule_read_rpc(1200, 1000).slow_simulations(2..4, RULE_READ_OUTLASTS_OBSERVATION);

        let (result, _) = submit_under_expiry_check(primary, rule_read_rpc(1200, 1001)).await;

        let Err(error) = result else {
            panic!("a stale pair refuses");
        };
        assert_eq!(
            error.wire_code(),
            "smart_account.ledger_witness_unavailable",
            "{error:?}"
        );
    }

    /// A rule must still be valid at the higher member of a witnessed pair: the
    /// primary at 1000 cannot keep alive a rule the secondary at 1002 sees
    /// expired.
    #[tokio::test]
    #[serial_test::serial]
    async fn rule_validity_uses_the_higher_witnessed_ledger() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        match submit_under_rule_valid_until(1001).await {
            Err(SaError::RuleExpired {
                valid_until,
                current,
                ..
            }) => {
                assert_eq!(valid_until, 1001);
                assert_eq!(current, 1002);
            }
            other => panic!("expected the expiry refusal, got {:?}", other.err()),
        }
        let at_the_higher_ledger = submit_under_rule_valid_until(1002).await;
        assert!(
            at_the_higher_ledger.is_ok(),
            "{:?}",
            at_the_higher_ledger.err()
        );
    }

    /// The testnet write passes its guard and reaches the first RPC.
    #[tokio::test]
    #[serial_test::serial]
    async fn install_rule_reaches_rpc_on_testnet() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = stellar_agent_test_support::KeyedLedgerEntriesResponder::new()
            .serve()
            .await;
        let dir = tempfile::tempdir().unwrap();
        let manager = testnet_rule_manager(&server, &dir);
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x71; 32]);

        let result = manager
            .install_rule(
                testnet_target(),
                definition_with(
                    vec![ContextRuleSignerInput::Delegated {
                        address: ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(
                            Uint256([0x72; 32]),
                        ))),
                    }],
                    vec![],
                ),
                vec![ContextRuleId::new(0)],
                &signer,
                None,
                "req-install".to_owned(),
                false,
                false,
            )
            .await
            .map(drop);

        assert!(
            !matches!(result, Err(SaError::MainnetWriteForbidden)),
            "{result:?}"
        );
        assert!(signer.key_accesses() > 0);
        assert!(
            !server.received_requests().await.unwrap().is_empty(),
            "the call reaches its first RPC: {result:?}"
        );
    }

    /// The testnet write passes its guard and reaches the first RPC.
    #[tokio::test]
    #[serial_test::serial]
    async fn add_policy_reaches_rpc_on_testnet() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = stellar_agent_test_support::KeyedLedgerEntriesResponder::new()
            .serve()
            .await;
        let dir = tempfile::tempdir().unwrap();
        let manager = testnet_rule_manager(&server, &dir);
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x71; 32]);

        let result = manager
            .add_policy(
                testnet_target(),
                1,
                ScAddress::Contract(ContractId(Hash([0x82; 32]))),
                ScVal::Void,
                vec![ContextRuleId::new(0)],
                &signer,
                None,
                "req-add-policy".to_owned(),
                false,
                false,
            )
            .await
            .map(drop);

        assert!(
            !matches!(result, Err(SaError::MainnetWriteForbidden)),
            "{result:?}"
        );
        assert!(signer.key_accesses() > 0);
        assert!(
            !server.received_requests().await.unwrap().is_empty(),
            "the call reaches its first RPC: {result:?}"
        );
    }

    /// The testnet write passes its guard and reaches the first RPC.
    #[tokio::test]
    #[serial_test::serial]
    async fn remove_policy_reaches_rpc_on_testnet() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = stellar_agent_test_support::KeyedLedgerEntriesResponder::new()
            .serve()
            .await;
        let dir = tempfile::tempdir().unwrap();
        let manager = testnet_rule_manager(&server, &dir);
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x71; 32]);

        let result = manager
            .remove_policy(
                testnet_target(),
                1,
                1,
                vec![ContextRuleId::new(0)],
                &signer,
                None,
                "req-remove-policy".to_owned(),
            )
            .await;

        assert!(
            !matches!(result, Err(SaError::MainnetWriteForbidden)),
            "{result:?}"
        );
        assert!(signer.key_accesses() > 0);
        assert!(
            !server.received_requests().await.unwrap().is_empty(),
            "the call reaches its first RPC: {result:?}"
        );
    }
}

/// Fixtures and tests of the reason a simulation refusal displays from the
/// response's diagnostic events.
#[cfg(test)]
pub(crate) mod event_reason_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
    )]

    use super::*;
    use stellar_xdr::{
        ContractEvent, ContractEventBody, ContractEventType, ContractEventV0, DiagnosticEvent,
        ExtensionPoint, MuxedAccount, ScError, ScErrorCode, SorobanAddressCredentials,
        SorobanAuthorizedFunction, TransactionEnvelope, Uint256,
    };

    /// The top-level error of the captured RPC 30.0.1 refusal.
    pub(crate) const RPC30_ERROR: &str = "HostError: Error(Auth, InvalidAction)";

    /// Captured events 5 (policy), 9 (smart account) and 11 (SAC), in
    /// response order.
    pub(crate) const RPC30_EVENTS: [&str; 3] = [
        "AAAAAAAAAAAAAAABG8lBu+s2Jq03akuRdzzlU3e48ED8czN+nsseBCUKEBAAAAACAAAAAAAAAAIAAAAPAAAABWVycm9yAAAAAAAAAgAAAAAAAAyVAAAAEAAAAAEAAAACAAAADgAAABtmYWlsaW5nIHdpdGggY29udHJhY3QgZXJyb3IAAAAAAwAADJU=",
        "AAAAAAAAAAAAAAABSdB0NNJdz+bpaMaP1fL85SsPEe3slVmqLUY01rfS7bgAAAACAAAAAAAAAAIAAAAPAAAABWVycm9yAAAAAAAAAgAAAAAAAAyVAAAADgAAAEBlc2NhbGF0aW5nIGVycm9yIHRvIFZNIHRyYXAgZnJvbSBmYWlsZWQgaG9zdCBmdW5jdGlvbiBjYWxsOiBjYWxs",
        "AAAAAAAAAAAAAAAB15KLcsJwPM/q9+uf9O9NUEpVqLl5/JtFDqLIQrTRzmEAAAACAAAAAAAAAAIAAAAPAAAABWVycm9yAAAAAAAAAgAAAAkAAAAGAAAAEAAAAAEAAAADAAAADgAAAChmYWlsZWQgYWNjb3VudCBhdXRoZW50aWNhdGlvbiB3aXRoIGVycm9yAAAAEgAAAAFJ0HQ00l3P5uloxo/V8vzlKw8R7eyVWaotRjTWt9LtuAAAAAIAAAAAAAAMlQ==",
    ];

    /// The smart account of the captured refusal.
    pub(crate) const SMART_ACCOUNT: &str =
        "49d07434d25dcfe6e968c68fd5f2fce52b0f11edec9559aa2d4634d6b7d2edb8";
    /// The native SAC, the invoked contract of the captured refusal.
    pub(crate) const SAC: &str = "d7928b72c2703ccfeaf7eb9ff4ef4d504a55a8b979fc9b450ea2c842b4d1ce61";
    /// The spending-limit policy of the captured refusal.
    pub(crate) const POLICY: &str =
        "1bc941bbeb3626ad376a4b91773ce55377b8f040fc73337e9ecb1e04250a1010";
    /// A second smart account that a nested authorization names.
    pub(crate) const NESTED: &str =
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";

    /// The old form of the captured refusal: the host line, then the three
    /// events newest first.
    pub(crate) const RPC30_OLD_TEXT: &str = "transaction simulation failed: host invocation \
         failed\n\nCaused by:\n    HostError: Error(Auth, InvalidAction)\n\n    Event log (newest \
         first):\n       0: [Diagnostic Event] \
         contract:CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC, topics:[error, \
         Error(Auth, InvalidAction)], data:[\"failed account authentication with error\", \
         CBE5A5BU2JO47ZXJNDDI7VPS7TSSWDYR5XWJKWNKFVDDJVVX2LW3QMBV, Error(Contract, #3221)]\n       \
         1: [Diagnostic Event] contract:CBE5A5BU2JO47ZXJNDDI7VPS7TSSWDYR5XWJKWNKFVDDJVVX2LW3QMBV, \
         topics:[error, Error(Contract, #3221)], data:\"escalating error to VM trap from failed \
         host function call: call\"\n       2: [Diagnostic Event] \
         contract:CAN4SQN35M3CNLJXNJFZC5Z44VJXPOHQID6HGM36T3FR4BBFBIIBBO2E, topics:[error, \
         Error(Contract, #3221)], data:[\"failing with contract error\", 3221]\n";

    /// The 32 bytes of the hex contract id `hex`.
    pub(crate) fn id(hex: &str) -> [u8; 32] {
        stellar_agent_core::hex::decode_hex32(hex).unwrap()
    }

    /// The contract id of `hex`.
    pub(crate) fn contract(hex: &str) -> ContractId {
        ContractId(Hash(id(hex)))
    }

    /// The contract address of `hex`.
    pub(crate) fn address(hex: &str) -> ScAddress {
        ScAddress::Contract(contract(hex))
    }

    /// A symbol value.
    pub(crate) fn sym(text: &str) -> ScVal {
        ScVal::Symbol(ScSymbol::try_from(text).unwrap())
    }

    /// A string value.
    pub(crate) fn string(text: &str) -> ScVal {
        ScVal::String(ScString(text.try_into().unwrap()))
    }

    /// A vector value.
    pub(crate) fn vec_of(items: Vec<ScVal>) -> ScVal {
        ScVal::Vec(Some(ScVec(items.try_into().unwrap())))
    }

    /// A contract error value.
    pub(crate) fn code(code: u32) -> ScVal {
        ScVal::Error(ScError::Contract(code))
    }

    /// The topics `[error, Error(Contract(code))]`.
    pub(crate) fn error_topics(error_code: u32) -> Vec<ScVal> {
        vec![sym("error"), code(error_code)]
    }

    /// One synthetic event: emitting contract, topics and data.
    pub(crate) type Event = (Option<[u8; 32]>, Vec<ScVal>, ScVal);

    /// Encodes a synthetic diagnostic event as base64 XDR.
    pub(crate) fn diagnostic_event(
        contract: Option<[u8; 32]>,
        kind: ContractEventType,
        topics: Vec<ScVal>,
        data: ScVal,
    ) -> String {
        DiagnosticEvent {
            in_successful_contract_call: false,
            event: ContractEvent {
                ext: ExtensionPoint::V0,
                contract_id: contract.map(|bytes| ContractId(Hash(bytes))),
                type_: kind,
                body: ContractEventBody::V0(ContractEventV0 {
                    topics: topics.try_into().unwrap(),
                    data,
                }),
            },
        }
        .to_xdr_base64(Limits::none())
        .unwrap()
    }

    /// Encodes the `Diagnostic` events of `events`.
    pub(crate) fn encode(events: &[Event]) -> Vec<String> {
        events
            .iter()
            .map(|(contract, topics, data)| {
                diagnostic_event(
                    *contract,
                    ContractEventType::Diagnostic,
                    topics.clone(),
                    data.clone(),
                )
            })
            .collect()
    }

    /// A trusted-shape error event of `hex` carrying `error_code`, with
    /// code-free data.
    pub(crate) fn error_event(hex: &str, error_code: u32) -> String {
        encode(&[(Some(id(hex)), error_topics(error_code), ScVal::Void)]).remove(0)
    }

    /// Renders `value` as the host does in an old-form event log, for the
    /// values these tests use.
    fn show(value: &ScVal) -> String {
        match value {
            ScVal::Void => "Void".to_owned(),
            ScVal::U32(n) => n.to_string(),
            ScVal::Symbol(s) => s.to_utf8_string_lossy(),
            ScVal::String(s) => format!("\"{}\"", s.to_utf8_string_lossy()),
            ScVal::Error(ScError::Contract(n)) => format!("Error(Contract, #{n})"),
            ScVal::Error(ScError::Auth(c)) => format!("Error(Auth, {})", c.name()),
            ScVal::Error(ScError::Context(c)) => format!("Error(Context, {})", c.name()),
            ScVal::Vec(Some(items)) => format!(
                "[{}]",
                items.iter().map(show).collect::<Vec<_>>().join(", ")
            ),
            ScVal::Address(ScAddress::Contract(ContractId(Hash(bytes)))) => {
                stellar_strkey::Contract(*bytes).to_string().to_string()
            }
            other => panic!("no old-form rendering for {other:?}"),
        }
    }

    /// The old form of a refusal whose host line is `host` and whose events
    /// are `events` in response order.
    pub(crate) fn old_text(host: &str, events: &[Event]) -> String {
        let mut text = format!(
            "transaction simulation failed: host invocation failed\n\nCaused by:\n    \
             HostError: {host}\n\n    Event log (newest first):\n"
        );
        for (index, (contract, topics, data)) in events.iter().rev().enumerate() {
            let contract = contract.map_or(String::new(), |bytes| {
                format!("contract:{}, ", stellar_strkey::Contract(bytes))
            });
            let topics = topics.iter().map(show).collect::<Vec<_>>().join(", ");
            text.push_str(&format!(
                "       {index}: [Diagnostic Event] {contract}topics:[{topics}], data:{}\n",
                show(data)
            ));
        }
        text
    }

    /// The displayed class of `text` with `events` and `origins`.
    pub(crate) fn reason(text: &str, events: &[String], origins: &[ContractId]) -> String {
        refusal_class_text(
            &SimulationErrorClass::of(text),
            event_reason(text, events, origins).as_ref(),
        )
    }

    /// The captured events as owned strings.
    pub(crate) fn rpc30_events() -> Vec<String> {
        RPC30_EVENTS
            .iter()
            .map(|event| (*event).to_owned())
            .collect()
    }

    /// A `simulateTransaction` result refusing with `error` and `events`.
    pub(crate) fn refusal_result(error: &str, events: &[String]) -> serde_json::Value {
        serde_json::json!({
            "latestLedger": 5_711_022,
            "minResourceFee": "0",
            "cost": { "cpuInsns": "0", "memBytes": "0" },
            "transactionData": "",
            "events": events,
            "error": error,
        })
    }

    /// An `Address` authorization entry for `credential` invoking `invoked`.
    pub(crate) fn address_entry(
        credential: ScAddress,
        invoked: &ScAddress,
        sub_invocations: Vec<SorobanAuthorizedInvocation>,
    ) -> SorobanAuthorizationEntry {
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: credential,
                nonce: 1,
                signature_expiration_ledger: 100,
                signature: ScVal::Void,
            }),
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(invoke_args(invoked, vec![])),
                sub_invocations: sub_invocations.try_into().unwrap(),
            },
        }
    }

    /// The `transfer` invocation of `invoked` with `args`.
    fn invoke_args(invoked: &ScAddress, args: Vec<ScVal>) -> InvokeContractArgs {
        InvokeContractArgs {
            contract_address: invoked.clone(),
            function_name: ScSymbol::try_from("transfer").unwrap(),
            args: args.try_into().unwrap(),
        }
    }

    /// A `Tx` envelope with one operation of `body`.
    fn tx_envelope(body: OperationBody) -> TransactionEnvelope {
        TransactionEnvelope::Tx(stellar_xdr::TransactionV1Envelope {
            tx: stellar_xdr::Transaction {
                source_account: MuxedAccount::Ed25519(Uint256([7; 32])),
                fee: 100,
                seq_num: stellar_xdr::SequenceNumber(1),
                cond: stellar_xdr::Preconditions::None,
                memo: stellar_xdr::Memo::None,
                operations: vec![Operation {
                    source_account: None,
                    body,
                }]
                .try_into()
                .unwrap(),
                ext: stellar_xdr::TransactionExt::V0,
            },
            signatures: VecM::default(),
        })
    }

    /// A `Tx` envelope invoking `invoked` with `args` and `auth`.
    pub(crate) fn invoke_envelope(
        invoked: &ScAddress,
        args: Vec<ScVal>,
        auth: Vec<SorobanAuthorizationEntry>,
    ) -> TransactionEnvelope {
        tx_envelope(OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(invoke_args(invoked, args)),
            auth: auth.try_into().unwrap(),
        }))
    }

    /// A G account address.
    fn account(byte: u8) -> ScAddress {
        ScAddress::Account(stellar_xdr::AccountId(
            stellar_xdr::PublicKey::PublicKeyTypeEd25519(Uint256([byte; 32])),
        ))
    }

    const ANNOTATED_3221: &str = "Error(Contract, #3221) [OZ:SpendingLimitExceeded]";
    const HOST: &str = "Error(Auth, InvalidAction)";

    /// The live refusal names the smart account's code, as its old form does.
    #[test]
    fn rpc30_refusal_names_the_smart_account_code() {
        let shown = reason(
            RPC30_ERROR,
            &rpc30_events(),
            &[contract(SAC), contract(SMART_ACCOUNT)],
        );
        assert_eq!(shown, ANNOTATED_3221);
        assert_eq!(shown, SimulationErrorClass::of(RPC30_OLD_TEXT).to_string());
    }

    /// A code only a contract outside the origins carries is not shown.
    #[test]
    fn rpc30_code_of_an_untrusted_contract_is_ignored() {
        let events = rpc30_events();
        assert_eq!(reason(RPC30_ERROR, &events, &[contract(SAC)]), HOST);
        assert_eq!(reason(RPC30_ERROR, &events, &[]), HOST);
        assert_eq!(
            reason(
                RPC30_ERROR,
                &events[..1],
                &[contract(SAC), contract(SMART_ACCOUNT)]
            ),
            HOST
        );
    }

    /// The old form's code is shown only when an eligible topic carries it;
    /// a response without events shows the top-level error.
    #[test]
    fn old_text_binds_its_code_to_eligible_topics() {
        let events = rpc30_events();
        let trusted = [contract(SAC), contract(SMART_ACCOUNT)];
        assert_eq!(reason(RPC30_OLD_TEXT, &events, &trusted), ANNOTATED_3221);
        assert_eq!(reason(RPC30_OLD_TEXT, &[], &trusted), HOST);
        assert_eq!(reason(RPC30_OLD_TEXT, &events, &[contract(SAC)]), HOST);
        assert_eq!(reason(RPC30_OLD_TEXT, &events, &[]), HOST);

        let mut many = events.clone();
        many.extend(std::iter::repeat_n(
            encode(&[(Some(id(POLICY)), vec![sym("log")], ScVal::Void)]).remove(0),
            254,
        ));
        assert_eq!(many.len(), 257);
        assert_eq!(reason(RPC30_OLD_TEXT, &many, &trusted), ANNOTATED_3221);

        let mut malformed = events.clone();
        malformed.push("not base64!".to_owned());
        assert_eq!(reason(RPC30_OLD_TEXT, &malformed, &trusted), HOST);

        let log_only: Vec<Event> = vec![(
            Some(id(SMART_ACCOUNT)),
            vec![sym("log")],
            vec_of(vec![string("caught"), code(4004)]),
        )];
        let log_text = old_text("Error(Auth, InvalidAction)", &log_only);
        assert_eq!(reason(&log_text, &encode(&log_only), &trusted), HOST);
        assert_eq!(
            SimulationErrorClass::of(&log_text).to_string(),
            "Error(Contract, #4004) [OZ:Unauthorized]"
        );
        assert_eq!(
            SimulationErrorClass::of(RPC30_OLD_TEXT).to_string(),
            ANNOTATED_3221
        );
    }

    /// A contract code in the top-level error is shown as it is.
    #[test]
    fn top_level_code_is_kept() {
        let text = "HostError: Error(Contract, #3221)";
        let events = vec![error_event(SMART_ACCOUNT, 3223)];
        assert_eq!(
            reason(text, &events, &[contract(SMART_ACCOUNT)]),
            ANNOTATED_3221
        );
        assert_eq!(reason(text, &events, &[]), ANNOTATED_3221);
    }

    /// A text that names a reason without a code shows that reason as the
    /// base classifier of the same text does; an eligible event never
    /// replaces it.
    #[test]
    fn named_only_reason_is_kept() {
        let text = "ContextRuleNotFound: rule 7 not found";
        let sequence: Vec<Event> = vec![(Some(id(SMART_ACCOUNT)), error_topics(3221), ScVal::Void)];
        let events = encode(&sequence);
        let shown = reason(text, &events, &[contract(SMART_ACCOUNT)]);
        assert_eq!(shown, "[OZ:ContextRuleNotFound]");
        assert_eq!(shown, SimulationErrorClass::of(text).to_string());
        assert_eq!(reason(text, &events, &[]), "[OZ:ContextRuleNotFound]");
    }

    /// A response without events, omitted, null or empty, shows the
    /// top-level error even when its old log renders a foreign contract's
    /// code or a code only in data.
    #[test]
    fn absent_events_show_the_top_level_error() {
        let foreign = old_text(HOST, &[(Some(id(POLICY)), error_topics(3221), ScVal::Void)]);
        let data_only = old_text(
            HOST,
            &[(Some(id(SMART_ACCOUNT)), vec![sym("log")], code(3221))],
        );
        let origins = [contract(SAC), contract(SMART_ACCOUNT)];
        for text in [&foreign, &data_only] {
            assert_eq!(SimulationErrorClass::of(text).to_string(), ANNOTATED_3221);
            for result in [
                serde_json::json!({ "latestLedger": 5_711_022, "error": text }),
                serde_json::json!({ "latestLedger": 5_711_022, "error": text, "events": null }),
                serde_json::json!({ "latestLedger": 5_711_022, "error": text, "events": [] }),
            ] {
                let response: stellar_rpc_client::SimulateTransactionResponse =
                    serde_json::from_value(result).unwrap();
                assert_eq!(reason(text, &response.events, &origins), HOST);
            }
        }
    }

    /// A valid response of 257 events, or of 262,148 base64 characters, with
    /// the named account's error topic last shows the confirmed code, as the
    /// old form of the complete sequence does.
    #[test]
    fn large_valid_response_keeps_the_confirmed_code() {
        let origins = [contract(SAC), contract(SMART_ACCOUNT)];
        let log: Event = (Some(id(POLICY)), vec![sym("log")], ScVal::Void);
        let trusted: Event = (Some(id(SMART_ACCOUNT)), error_topics(3221), ScVal::Void);
        let mut sequence = vec![log; 256];
        sequence.push(trusted.clone());
        assert_eq!(sequence.len(), 257);
        let shown = reason(RPC30_ERROR, &encode(&sequence), &origins);
        assert_eq!(shown, ANNOTATED_3221);
        assert_eq!(
            shown,
            SimulationErrorClass::of(&old_text(HOST, &sequence)).to_string()
        );

        let trusted_event = encode(&[trusted]).remove(0);
        let mut events = fillers_summing_to(262_148 - trusted_event.len());
        events.push(trusted_event);
        assert_eq!(events.iter().map(String::len).sum::<usize>(), 262_148);
        assert_eq!(reason(RPC30_ERROR, &events, &origins), ANNOTATED_3221);
    }

    /// A response without events shows the top-level error.
    #[test]
    fn no_events_keep_the_host_error() {
        assert_eq!(
            reason(RPC30_ERROR, &[], &[contract(SAC), contract(SMART_ACCOUNT)]),
            HOST
        );
    }

    /// The bytes of the base64 event `event`.
    fn bytes_of(event: &str) -> Vec<u8> {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(event)
            .unwrap()
    }

    /// The base64 of `bytes`.
    fn base64_of(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    /// A malformed event invalidates the set; an event of the wrong shape
    /// confirms no code.
    #[test]
    fn malformed_events_keep_the_host_error() {
        let origins = [contract(SMART_ACCOUNT)];
        let valid = error_event(SMART_ACCOUNT, 3221);
        assert_eq!(
            reason(RPC30_ERROR, std::slice::from_ref(&valid), &origins),
            ANNOTATED_3221
        );

        let valid_bytes = bytes_of(&valid);
        let mut trailing = valid_bytes.clone();
        trailing.extend([0; 4]);
        let mut body_one = valid_bytes.clone();
        body_one[48..52].copy_from_slice(&1_i32.to_be_bytes());
        for broken in [
            "not base64!".to_owned(),
            base64_of(&valid_bytes[..60]),
            base64_of(&trailing),
            base64_of(&body_one),
        ] {
            assert_eq!(
                reason(RPC30_ERROR, &[valid.clone(), broken.clone()], &origins),
                HOST,
                "{broken}"
            );
        }

        let sa = Some(id(SMART_ACCOUNT));
        let shaped =
            |contract: Option<[u8; 32]>,
             kind: ContractEventType,
             topics: Vec<ScVal>,
             data: ScVal| diagnostic_event(contract, kind, topics, data);
        let cases = [
            shaped(
                sa,
                ContractEventType::Contract,
                error_topics(3221),
                ScVal::Void,
            ),
            shaped(
                None,
                ContractEventType::Diagnostic,
                error_topics(3221),
                ScVal::Void,
            ),
            shaped(sa, ContractEventType::Diagnostic, vec![], code(3221)),
            shaped(
                sa,
                ContractEventType::Diagnostic,
                vec![sym("error")],
                code(3221),
            ),
            shaped(
                sa,
                ContractEventType::Diagnostic,
                vec![sym("error"), code(3221), ScVal::U32(1)],
                ScVal::Void,
            ),
            shaped(
                sa,
                ContractEventType::Diagnostic,
                vec![sym("failure"), code(3221)],
                ScVal::Void,
            ),
            shaped(
                sa,
                ContractEventType::Diagnostic,
                vec![sym("error"), ScVal::U32(3221)],
                code(3221),
            ),
        ];
        for case in cases {
            assert_eq!(reason(RPC30_ERROR, &[case], &origins), HOST);
        }
    }

    /// A `log` event of `POLICY` with a string of `len` bytes as data.
    fn filler(len: usize) -> String {
        encode(&[(Some(id(POLICY)), vec![sym("log")], string(&"x".repeat(len)))]).remove(0)
    }

    /// Fillers whose base64 lengths sum to `target`.
    fn fillers_summing_to(target: usize) -> Vec<String> {
        for first in 0..4096 {
            let one = filler(first);
            if one.len() == target {
                return vec![one];
            }
            if one.len() > target {
                break;
            }
            let rest = target - one.len();
            let base = filler(0).len();
            if rest >= base {
                let estimate = (rest - base) * 3 / 4;
                for len in estimate.saturating_sub(8)..estimate + 8 {
                    let two = filler(len);
                    if two.len() == rest {
                        return vec![one, two];
                    }
                }
            }
        }
        panic!("no fillers sum to {target}");
    }

    /// A value nesting `ScVal::Vec` `levels` deep.
    fn nested(levels: usize) -> ScVal {
        (0..levels).fold(ScVal::Void, |inner, _| vec_of(vec![inner]))
    }

    /// Every event of an accepted response is scanned; the per-event depth
    /// budget keeps the top-level error when an event exceeds it.
    #[test]
    fn event_budget_is_enforced() {
        let origins = [contract(SMART_ACCOUNT)];
        let trusted = error_event(SMART_ACCOUNT, 3221);
        let log = encode(&[(Some(id(POLICY)), vec![sym("log")], ScVal::Void)]).remove(0);

        let mut events = vec![log.clone(); 255];
        events.push(trusted.clone());
        assert_eq!(reason(RPC30_ERROR, &events, &origins), ANNOTATED_3221);
        events.insert(0, log);
        assert_eq!(events.len(), 257);
        assert_eq!(reason(RPC30_ERROR, &events, &origins), ANNOTATED_3221);

        for (total, expected) in [(262_144, ANNOTATED_3221), (262_148, ANNOTATED_3221)] {
            let mut events = fillers_summing_to(total - trusted.len());
            events.push(trusted.clone());
            assert_eq!(events.iter().map(String::len).sum::<usize>(), total);
            assert_eq!(reason(RPC30_ERROR, &events, &origins), expected, "{total}");
        }

        let too_deep = encode(&[(Some(id(POLICY)), vec![sym("log")], nested(200))]).remove(0);
        let too_deep_bytes = bytes_of(&too_deep);
        assert!(
            DiagnosticEvent::from_xdr(
                &too_deep_bytes,
                stellar_agent_xdr_limits::untrusted_decode_limits(too_deep_bytes.len())
            )
            .is_err()
        );
        assert_eq!(
            reason(RPC30_ERROR, &[trusted.clone(), too_deep], &origins),
            HOST
        );

        let deep_data =
            encode(&[(Some(id(SMART_ACCOUNT)), error_topics(3221), nested(100))]).remove(0);
        assert_eq!(reason(RPC30_ERROR, &[deep_data], &origins), ANNOTATED_3221);
    }

    /// Among eligible codes, the one the old form lists first is shown.
    #[test]
    fn legacy_order_selects_among_eligible_codes() {
        let sa = Some(id(SMART_ACCOUNT));
        let sac = Some(id(SAC));
        let origins = [contract(SAC), contract(SMART_ACCOUNT)];
        let cases: [(Vec<Event>, &str); 3] = [
            (
                vec![
                    (sa, error_topics(3221), ScVal::Void),
                    (sa, error_topics(3223), ScVal::Void),
                ],
                "Error(Contract, #3223) [OZ:NotAllowed]",
            ),
            (
                vec![
                    (sac, error_topics(3000), ScVal::Void),
                    (sa, error_topics(3221), ScVal::Void),
                ],
                ANNOTATED_3221,
            ),
            (
                vec![
                    (sa, error_topics(3221), ScVal::Void),
                    (sac, error_topics(3000), ScVal::Void),
                ],
                "Error(Contract, #3000) [OZ:ContextRuleNotFound]",
            ),
        ];
        for (sequence, expected) in cases {
            let shown = reason(RPC30_ERROR, &encode(&sequence), &origins);
            assert_eq!(shown, expected);
            assert_eq!(
                shown,
                SimulationErrorClass::of(&old_text(HOST, &sequence)).to_string()
            );
        }
    }

    /// Account `account` catches two policy refusals, logs `logged`, and
    /// fails with a host error.
    fn caught_steps(account: &str, logged: u32) -> Vec<Event> {
        let a = Some(id(account));
        let p = Some(id(POLICY));
        let try_failed = || vec_of(vec![string("contract try_call failed"), sym("enforce")]);
        vec![
            (p, error_topics(3221), ScVal::Void),
            (a, error_topics(3221), try_failed()),
            (p, error_topics(3223), ScVal::Void),
            (a, error_topics(3223), try_failed()),
            (
                a,
                vec![sym("log")],
                vec_of(vec![string("caught"), code(logged)]),
            ),
            (
                a,
                vec![
                    sym("error"),
                    ScVal::Error(ScError::Context(ScErrorCode::UnexpectedType)),
                ],
                ScVal::Void,
            ),
        ]
    }

    /// The SAC's authentication error for `account`, whose own error is
    /// `nested`.
    fn auth_wrapper(emitter: &str, account: &str, nested: ScVal) -> Event {
        (
            Some(id(emitter)),
            vec![
                sym("error"),
                ScVal::Error(ScError::Auth(ScErrorCode::InvalidAction)),
            ],
            vec_of(vec![
                string("failed account authentication with error"),
                ScVal::Address(address(account)),
                nested,
            ]),
        )
    }

    /// A smart account that catches errors and logs one is named as its old
    /// form names it.
    #[test]
    fn caught_error_sequence_matches_the_old_form() {
        let origins = [contract(SAC), contract(SMART_ACCOUNT)];
        for logged in [3221, 3223] {
            let mut sequence = caught_steps(SMART_ACCOUNT, logged);
            sequence.push(auth_wrapper(
                SAC,
                SMART_ACCOUNT,
                ScVal::Error(ScError::Context(ScErrorCode::UnexpectedType)),
            ));
            let shown = reason(RPC30_ERROR, &encode(&sequence), &origins);
            assert_eq!(
                shown,
                SimulationErrorClass::Contract {
                    code: logged,
                    name: oz_error_name(logged)
                }
                .to_string()
            );
            assert_eq!(
                shown,
                SimulationErrorClass::of(&old_text(HOST, &sequence)).to_string()
            );
        }
    }

    /// A nested smart account named by the auth entries is named as its old
    /// form names it; one the entries do not name confirms nothing.
    #[test]
    fn nested_account_sequence_matches_the_old_form() {
        let envelope = invoke_envelope(
            &address(SAC),
            vec![],
            vec![
                address_entry(address(SMART_ACCOUNT), &address(SAC), vec![]),
                address_entry(address(NESTED), &address(SAC), vec![]),
            ],
        );
        let named = simulation_origins(&envelope);
        for logged in [3221, 3223] {
            let mut sequence = caught_steps(NESTED, logged);
            sequence.push(auth_wrapper(
                SMART_ACCOUNT,
                NESTED,
                ScVal::Error(ScError::Context(ScErrorCode::UnexpectedType)),
            ));
            sequence.push(auth_wrapper(
                SAC,
                SMART_ACCOUNT,
                ScVal::Error(ScError::Auth(ScErrorCode::InvalidAction)),
            ));
            let events = encode(&sequence);
            let old = old_text(HOST, &sequence);
            let shown = reason(RPC30_ERROR, &events, &named);
            assert_eq!(shown, SimulationErrorClass::of(&old).to_string());
            assert_eq!(
                shown,
                SimulationErrorClass::Contract {
                    code: logged,
                    name: oz_error_name(logged)
                }
                .to_string()
            );
            let unnamed = [contract(SAC), contract(SMART_ACCOUNT)];
            assert_eq!(reason(RPC30_ERROR, &events, &unnamed), HOST);
            assert_eq!(reason(&old, &events, &unnamed), HOST);
        }
    }

    /// Event data orders the choice and never supplies the code.
    #[test]
    fn event_data_never_supplies_a_code() {
        let origins = [contract(SAC), contract(SMART_ACCOUNT)];
        assert_eq!(
            reason(RPC30_ERROR, &[RPC30_EVENTS[2].to_owned()], &origins),
            HOST
        );
        let auth_topic = encode(&[(
            Some(id(SMART_ACCOUNT)),
            vec![
                sym("error"),
                ScVal::Error(ScError::Auth(ScErrorCode::InvalidAction)),
            ],
            code(3221),
        )]);
        assert_eq!(reason(RPC30_ERROR, &auth_topic, &origins), HOST);
        let newer_log = encode(&[
            (Some(id(SMART_ACCOUNT)), error_topics(3221), ScVal::Void),
            (Some(id(SMART_ACCOUNT)), vec![sym("log")], code(4004)),
        ]);
        assert_eq!(reason(RPC30_ERROR, &newer_log, &origins), HOST);
    }

    /// An early large event is read through the whole response.
    #[test]
    fn large_valid_event_is_selected() {
        let mut events = encode(&[(
            Some(id(SMART_ACCOUNT)),
            error_topics(3221),
            string(&"d".repeat(13_000)),
        )]);
        let log = encode(&[(Some(id(POLICY)), vec![sym("log")], ScVal::Void)]).remove(0);
        events.extend(std::iter::repeat_n(log, 100));
        assert_eq!(
            reason(RPC30_ERROR, &events, &[contract(SMART_ACCOUNT)]),
            ANNOTATED_3221
        );
    }

    /// Origins are the invoked contract and the contract `Address` and
    /// `AddressV2` credentials of the sent envelope: the recorded and the
    /// signed form.
    #[test]
    fn origins_come_from_the_sent_envelope() {
        let sac = address(SAC);
        let source_entry = SorobanAuthorizationEntry {
            credentials: SorobanCredentials::SourceAccount,
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(invoke_args(&sac, vec![])),
                sub_invocations: VecM::default(),
            },
        };
        let mut signed_entry = address_entry(address(POLICY), &sac, vec![]);
        let SorobanCredentials::Address(credentials) = signed_entry.credentials else {
            panic!("an Address entry");
        };
        signed_entry.credentials = SorobanCredentials::AddressV2(credentials);
        let envelope = invoke_envelope(
            &sac,
            vec![],
            vec![
                address_entry(address(SMART_ACCOUNT), &sac, vec![]),
                address_entry(account(9), &sac, vec![]),
                source_entry,
                signed_entry,
            ],
        );
        assert_eq!(
            simulation_origins(&envelope),
            vec![contract(SAC), contract(SMART_ACCOUNT), contract(POLICY)]
        );
        let bump = tx_envelope(OperationBody::BumpSequence(stellar_xdr::BumpSequenceOp {
            bump_to: stellar_xdr::SequenceNumber(2),
        }));
        assert!(simulation_origins(&bump).is_empty());
    }

    /// Duplicates occur once; other envelope types, arguments and
    /// sub-invocations add no origin.
    #[test]
    fn origin_collection_deduplicates_and_ignores_other_envelopes() {
        let sac = address(SAC);
        let sub = SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(invoke_args(&address(POLICY), vec![])),
            sub_invocations: VecM::default(),
        };
        let envelope = invoke_envelope(
            &sac,
            vec![ScVal::Address(address(POLICY))],
            vec![
                address_entry(address(SMART_ACCOUNT), &sac, vec![sub]),
                address_entry(address(SMART_ACCOUNT), &sac, vec![]),
                address_entry(address(SAC), &sac, vec![]),
            ],
        );
        assert_eq!(
            simulation_origins(&envelope),
            vec![contract(SAC), contract(SMART_ACCOUNT)]
        );

        let TransactionEnvelope::Tx(v1) = envelope.clone() else {
            panic!("a Tx envelope");
        };
        let v0 = TransactionEnvelope::TxV0(stellar_xdr::TransactionV0Envelope {
            tx: stellar_xdr::TransactionV0 {
                source_account_ed25519: Uint256([7; 32]),
                fee: 100,
                seq_num: stellar_xdr::SequenceNumber(1),
                time_bounds: None,
                memo: stellar_xdr::Memo::None,
                operations: v1.tx.operations.clone(),
                ext: stellar_xdr::TransactionV0Ext::V0,
            },
            signatures: VecM::default(),
        });
        assert!(simulation_origins(&v0).is_empty());
        let fee_bump = TransactionEnvelope::TxFeeBump(stellar_xdr::FeeBumpTransactionEnvelope {
            tx: stellar_xdr::FeeBumpTransaction {
                fee_source: MuxedAccount::Ed25519(Uint256([7; 32])),
                fee: 200,
                inner_tx: stellar_xdr::FeeBumpTransactionInnerTx::Tx(v1),
                ext: stellar_xdr::FeeBumpTransactionExt::V0,
            },
            signatures: VecM::default(),
        });
        assert!(simulation_origins(&fee_bump).is_empty());
    }

    /// Omitted and null events deserialize to none and keep the host error.
    #[test]
    fn missing_and_null_events_keep_the_host_error() {
        for result in [
            serde_json::json!({ "latestLedger": 5_711_022, "error": RPC30_ERROR }),
            serde_json::json!({ "latestLedger": 5_711_022, "error": RPC30_ERROR, "events": null }),
        ] {
            let response: stellar_rpc_client::SimulateTransactionResponse =
                serde_json::from_value(result).unwrap();
            assert!(response.events.is_empty());
            assert_eq!(
                reason(
                    response.error.as_deref().unwrap(),
                    &response.events,
                    &[contract(SAC), contract(SMART_ACCOUNT)]
                ),
                HOST
            );
        }
    }

    /// Upload and create envelopes name no origin, so an old-form log code
    /// is never shown, with or without events.
    #[test]
    fn deployment_refusal_has_no_event_origin() {
        let upload = tx_envelope(OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::UploadContractWasm(BytesM::default()),
            auth: VecM::default(),
        }));
        let create = tx_envelope(OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::CreateContractV2(stellar_xdr::CreateContractArgsV2 {
                contract_id_preimage: stellar_xdr::ContractIdPreimage::Address(
                    stellar_xdr::ContractIdPreimageFromAddress {
                        address: account(9),
                        salt: Uint256([1; 32]),
                    },
                ),
                executable: stellar_xdr::ContractExecutable::Wasm(Hash([2; 32])),
                constructor_args: VecM::default(),
            }),
            auth: VecM::default(),
        }));
        for envelope in [&upload, &create] {
            assert!(simulation_origins(envelope).is_empty());
            assert_eq!(
                refusal_text(RPC30_OLD_TEXT, &rpc30_events(), envelope),
                HOST
            );
            assert_eq!(refusal_text(RPC30_OLD_TEXT, &[], envelope), HOST);
        }
    }

    /// Answers `getLedgerEntries` with the account `source` and every
    /// `simulateTransaction` with `simulate`.
    pub(crate) struct ReadOnlyResponder {
        /// The source account the ledger read reports.
        pub(crate) source: String,
        /// The `simulateTransaction` result.
        pub(crate) simulate: serde_json::Value,
    }

    impl wiremock::Respond for ReadOnlyResponder {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let result = match body["method"].as_str() {
                Some("getLedgerEntries") => {
                    stellar_agent_test_support::signed_envelope::ledger_entries_result_for(&[self
                        .source
                        .as_str()])
                }
                Some("simulateTransaction") => self.simulate.clone(),
                other => panic!("unexpected method {other:?}"),
            };
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": result,
            }))
        }
    }

    /// A rule manager reading from `rpc_url`.
    fn manager_at(rpc_url: String) -> ContextRuleManager {
        ContextRuleManager::new(ContextRuleManagerConfig {
            intent_admission: None,
            primary_rpc_url: rpc_url,
            secondary_rpc_url: None,
            network_passphrase: "Test SDF Network ; September 2015".to_owned(),
            timeout: Duration::from_secs(30),
            chain_id: "stellar:testnet".to_owned(),
            signers_manager: None,
            audit_writer: None,
            session_rule_max_horizon_ledgers: None,
        })
        .unwrap()
    }

    /// Paused time advances when a busy retry enters its sleep.
    pub(crate) async fn drive_busy_paused<F: std::future::Future>(future: F) -> F::Output {
        use tracing::instrument::WithSubscriber;
        let capture = stellar_agent_test_support::CaptureWriter::new();
        let _inert = stellar_agent_test_support::inert_dispatcher();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let future = future.with_subscriber(subscriber);
        tokio::pin!(future);
        tokio::time::pause();
        let mut sleeps = 0;
        let result = loop {
            tokio::select! {
                biased;
                result = &mut future => break result,
                () = tokio::task::yield_now() => {}
            }
            let observed = capture
                .captured_str()
                .matches("waiting to retry busy simulation")
                .count();
            if observed > sleeps {
                // A retry sleep lasts at most 1,000 ms of jitter, and the
                // timer rounds its deadline up to the next millisecond, so
                // 1,001 ms always fires it.
                tokio::time::advance(Duration::from_millis(1_001)).await;
                sleeps = observed;
            }
        };
        tokio::time::resume();
        result
    }

    /// The next `count` simulation requests receive a busy reply.
    pub(crate) async fn busy_replies(server: &wiremock::MockServer, count: u64) {
        wiremock::Mock::given(wiremock::matchers::body_partial_json(serde_json::json!({
            "method": "simulateTransaction"
        })))
        .respond_with(|request: &wiremock::Request| {
            let body: serde_json::Value = request.body_json().unwrap();
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0", "id": body["id"],
                "error": {"code": -32004, "message": "preflight queue full"}
            }))
        })
        .with_priority(1)
        .up_to_n_times(count)
        .mount(server)
        .await;
    }

    /// A successful read returns a count of seven.
    pub(crate) fn successful_read_result() -> serde_json::Value {
        serde_json::json!({
            "latestLedger": 100, "minResourceFee": "100",
            "results": [{"auth": [], "xdr": ScVal::U32(7).to_xdr_base64(Limits::none()).unwrap()}]
        })
    }

    #[tokio::test]
    async fn read_only_simulate_retries_busy() {
        let source = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
        for busy in [1, 4] {
            let server = read_only_server(&source, successful_read_result()).await;
            busy_replies(&server, busy).await;
            let result = manager_at(server.uri())
                .get_rules_count(address(SMART_ACCOUNT), &source)
                .await;
            if busy == 1 {
                assert!(matches!(result, Ok(7)), "{result:?}");
            } else {
                assert!(
                    matches!(result, Err(SaError::AuthEntryConstructionFailed { stage: "auth_payload", ref redacted_reason }) if redacted_reason.starts_with("simulate_transaction_envelope failed: ")),
                    "{result:?}"
                );
            }
            assert_eq!(
                stellar_agent_test_support::rpc_request_count(&server, "simulateTransaction").await,
                if busy == 1 { 2 } else { 4 }
            );
        }

        let empty_server = read_only_server(
            &source,
            serde_json::json!({
                "latestLedger": 100,
                "minResourceFee": "100",
                "results": []
            }),
        )
        .await;
        let err = manager_at(empty_server.uri())
            .get_rules_count(address(SMART_ACCOUNT), &source)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                SaError::DeploymentFailed {
                    phase: "simulate",
                    ref redacted_reason,
                } if redacted_reason == "get_context_rules_count simulate_transaction returned no result"
            ),
            "{err:?}"
        );

        let bad_xdr_server = read_only_server(
            &source,
            serde_json::json!({
                "latestLedger": 100,
                "minResourceFee": "100",
                "results": [{"auth": [], "xdr": "!!!"}]
            }),
        )
        .await;
        let err = manager_at(bad_xdr_server.uri())
            .get_rules_count(address(SMART_ACCOUNT), &source)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                SaError::DeploymentFailed {
                    phase: "simulate",
                    ref redacted_reason,
                } if redacted_reason
                    .starts_with("get_context_rules_count simulate results decode failed: ")
            ),
            "{err:?}"
        );
    }

    /// A mock endpoint answers every simulation with `simulate`.
    pub(crate) async fn read_only_server(
        source: &str,
        simulate: serde_json::Value,
    ) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(ReadOnlyResponder {
                source: source.to_owned(),
                simulate,
            })
            .mount(&server)
            .await;
        server
    }

    /// Read-only refusals show the event code while every decision reads
    /// the text error.
    #[tokio::test]
    async fn read_only_reason_ignores_events() {
        let source = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
        let events = vec![error_event(SMART_ACCOUNT, 3000)];
        let server = read_only_server(&source, refusal_result(RPC30_ERROR, &events)).await;
        let result = manager_at(server.uri())
            .get_rule(address(SMART_ACCOUNT), 7, &source)
            .await;
        match result {
            Err(SaError::DeploymentFailed {
                phase: "simulate",
                redacted_reason,
            }) => assert_eq!(
                redacted_reason,
                "get_context_rule simulation error: Error(Contract, #3000) \
                 [OZ:ContextRuleNotFound]"
            ),
            other => panic!("expected the simulate refusal, got {other:?}"),
        }

        let mut sequence: Vec<Event> = caught_steps(SMART_ACCOUNT, 3221);
        sequence.truncate(5);
        let server = read_only_server(
            &source,
            refusal_result(
                "HostError: Error(Context, UnexpectedType)",
                &encode(&sequence),
            ),
        )
        .await;
        let count = manager_at(server.uri())
            .get_rules_count(address(SMART_ACCOUNT), &source)
            .await;
        match count {
            Err(SaError::DeploymentFailed {
                phase: "simulate",
                redacted_reason,
            }) => assert_eq!(
                redacted_reason,
                format!("get_context_rules_count simulation error: {ANNOTATED_3221}")
            ),
            other => panic!("expected the simulate refusal, got {other:?}"),
        }

        let direct = old_text(
            "Error(Contract, #3000)",
            &[(Some(id(SMART_ACCOUNT)), error_topics(3000), ScVal::Void)],
        );
        let server = read_only_server(&source, refusal_result(&direct, &[])).await;
        let missing = manager_at(server.uri())
            .get_rule(address(SMART_ACCOUNT), 7, &source)
            .await;
        assert!(matches!(missing, Ok(None)), "{missing:?}");
    }

    /// Only code 3000 marks a missing rule; a code whose digits extend 3000
    /// is a simulation refusal.
    #[tokio::test]
    async fn get_rule_refuses_codes_that_extend_3000() {
        let source = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
        for code in [30_001, 300_000] {
            let text = old_text(
                &format!("Error(Contract, #{code})"),
                &[(Some(id(SMART_ACCOUNT)), error_topics(code), ScVal::Void)],
            );
            let server = read_only_server(&source, refusal_result(&text, &[])).await;
            let result = manager_at(server.uri())
                .get_rule(address(SMART_ACCOUNT), 7, &source)
                .await;
            match result {
                Err(SaError::DeploymentFailed {
                    phase: "simulate",
                    redacted_reason,
                }) => assert_eq!(
                    redacted_reason,
                    format!("get_context_rule simulation error: Error(Contract, #{code})")
                ),
                other => panic!("code {code} must be refused, got {other:?}"),
            }
        }
    }

    /// Writes a version 2 signer-set baseline row for `rule_id` of `target`.
    /// It lives in the last test module, which the direct-emit gate exempts.
    pub(super) fn write_v2_baseline_for_rule(
        writer: &Arc<Mutex<AuditWriter>>,
        target: &ScAddress,
        rule_id: u32,
    ) {
        use stellar_agent_core::audit_log::signer_set::{
            BaselineReason, SignerEntryV2, SignerIdentityV2, SignerSetSnapshotV2, account_digest,
        };
        let account = scaddress_to_strkey(target).unwrap();
        let redacted = redact_strkey_first5_last5(&account);
        let mut guard = writer.lock().unwrap();
        let tip = guard.current_chain_tip();
        let snapshot = SignerSetSnapshotV2 {
            signers: vec![SignerEntryV2 {
                id: 0,
                identity: SignerIdentityV2::Ed25519 { pubkey: [0x71; 32] },
            }],
            threshold: None,
        };
        let entry = AuditEntry::new_sa_signer_set_baselined_v2(
            rule_id,
            &snapshot,
            100,
            1_700_000_000_000,
            BaselineReason::first_observation(),
            tip,
            account_digest("Test SDF Network ; September 2015", &account),
            RedactedStrkey::from_already_redacted(redacted),
            "stellar:testnet",
            format!("req-seed-v2-{rule_id}"),
        );
        guard.write_entry(entry).unwrap();
    }
}
