//! Upgrade timelock surface (configurable on-chain execution delay).
//!
//! Production wrapper for the OZ `stellar-governance v0.7.2` `Timelock`
//! contract surface (`packages/governance/src/timelock/`, SHA `a9c4216`).
//!
//! # What this module does
//!
//! Provides four off-chain primitives that wrap on-chain OZ Timelock calls:
//!
//! - [`schedule_upgrade`] schedules a timelock operation via `Timelock::schedule`.
//! - [`cancel`] cancels a pending operation via `Timelock::cancel`.
//! - [`execute`] executes a ready operation via `Timelock::execute`.
//! - [`list_pending`] enumerates pending operations from the audit log +
//!   cross-RPC `get_operation_state` validation.
//!
//! # What this module does NOT do
//!
//! - Administer timelock roles (PROPOSER / CANCELLER / EXECUTOR / Admin); that
//!   is the timelock controller contract's own governance surface.
//! - Update the minimum delay (`update_delay`), which is not exposed.
//! - Govern which contracts can be targets; policy is the operator's concern.
//!
//! # Security properties
//!
//! 1. **Authorisation model on `schedule`**: proposer = signer's account_id;
//!    PROPOSER_ROLE must be granted on-chain; unauthorised invocations surface
//!    as [`SaError::TimelockScheduleFailed`] with reason `Unauthorized`.
//! 2. **Salt derivation**: `sha256(request_id_bytes || timestamp_nanos_be)`.
//!    Non-deterministic per call; same args with different request_id or time
//!    produce different operation_ids.
//! 3. **Event-emission integrity**: every submit path cross-confirms the
//!    expected OZ event (`OperationScheduled`, `OperationCancelled`,
//!    `OperationExecuted`) in the transaction's contract events before
//!    returning `Ok`.
//! 4. **`execute()` ready-window race**: pre-check `get_operation_state`
//!    cross-RPC before submitting; fail-CLOSED if not `Ready`.
//! 5. **`list_pending` cross-RPC**: query both RPCs; divergence returns
//!    [`SaError::NetworkRpcDivergence`].
//!
//! # Canonical authority
//!
//! There is no timelock off-chain handler outside this wallet module, so the
//! OpenZeppelin on-chain contract is the sole canonical authority. All error
//! codes, event shapes, operation-state sentinel values, and the
//! `hash_operation` ABI are sourced from
//! `packages/governance/src/timelock/mod.rs` and
//! `packages/governance/src/timelock/storage.rs` in the
//! `stellar-governance v0.7.2` contract source.

use sha2::{Digest as _, Sha256};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use stellar_agent_core::{
    audit_log::{entry::AuditEntry, writer::AuditWriter},
    observability::{RedactedStrkey, redact_strkey_first5_last5},
    rpc_budget::{SequentialRpcBudget, bound_stage},
    scval::scval_variant_name,
};
use stellar_agent_network::signing::Signer;
use stellar_agent_network::simulated_resources::decode_simulation_results;
use stellar_agent_network::submit::{RECHECK_INTERVAL, sleep_before_next_poll};
use stellar_agent_network::{StellarRpcClient, TransactionRecord};
use stellar_baselib::account::{Account as BaselibAccount, AccountBehavior};
use stellar_baselib::transaction::TransactionBehavior;
use stellar_baselib::transaction_builder::{TransactionBuilder, TransactionBuilderBehavior};
use stellar_rpc_client::Client;
use stellar_xdr::{
    AccountId, ContractEventBody, ContractEventV0, Hash, HostFunction, InvokeContractArgs,
    InvokeHostFunctionOp, Operation, OperationBody, ScAddress, ScBytes, ScSymbol, ScVal, ScVec,
    VecM,
};
// The upstream typed error enum from stellar-governance v0.7.2
// (packages/governance/src/timelock/mod.rs:325-340, SHA a9c4216).
// TimelockError is #[repr(u32)] so `as u32` is safe and produces the same wire
// codes as the on-chain contract.
use stellar_governance::timelock::TimelockError as OzTimelockError;
use tracing::info;

use crate::SaError;
use crate::error::{
    TimelockCancelFailureReason, TimelockExecuteFailureReason, TimelockScheduleFailureReason,
};
use crate::managers::credentials::AuditWriterPoisonContext;
use crate::managers::rules::{
    BASE_FEE_STROOPS, augment_with_oz_error_name, parse_c_strkey_to_smart_account, refusal_text,
};
use crate::signing::ledger_witness::checked_secondary_rpc_url;
use crate::submit::refuse_mainnet_sa;
use crate::timelock_submit::TimelockSubmitFailure;

// ── OZ Timelock error codes ───────────────────────────────────────────────────
// Referenced as `OzTimelockError::Variant as u32`.
// Enum: stellar-governance v0.7.2, packages/governance/src/timelock/mod.rs:325-340,
// SHA a9c4216. All codes are #[repr(u32)] with fixed values that match the on-chain
// contract ABI.
//
// OzTimelockError::OperationAlreadyScheduled  = 4000
// OzTimelockError::InsufficientDelay          = 4001
// OzTimelockError::InvalidOperationState      = 4002
// OzTimelockError::UnexecutedPredecessor      = 4003
// OzTimelockError::Unauthorized               = 4004
// OzTimelockError::MinDelayNotSet             = 4005
// OzTimelockError::OperationNotScheduled      = 4006

// ── State sentinel values (storage.rs:UNSET_LEDGER / DONE_LEDGER) ────────────
// packages/governance/src/timelock/mod.rs:352-357 (SHA a9c4216)
const UNSET_LEDGER: u32 = 0;
const DONE_LEDGER: u32 = 1;

/// Collective wall-clock budget for [`list_pending`]'s per-candidate
/// cross-RPC scan.
const LIST_PENDING_TOTAL_BUDGET: Duration = Duration::from_secs(60);

/// Submission polling timeout of the `schedule`, `cancel` and `execute`
/// submissions, and the deadline their pre-submit steps share.
const TIMELOCK_SUBMIT_TIMEOUT: Duration = Duration::from_secs(60);

/// Deadline of each read-only operation query: the `get_operation_ledger`
/// read of one endpoint, and the paired `hash_operation` simulations.
const TIMELOCK_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a check of both endpoints waits for one that is a ledger behind.
const CATCH_UP_TIMEOUT: Duration = Duration::from_secs(20);

/// Leading characters of a transaction hash that the timelock `info` and
/// `debug` logs show.
const TX_HASH_LOG_PREFIX_LEN: usize = 16;

// ── Types ─────────────────────────────────────────────────────────────────────

/// Opaque 32-byte operation identifier returned by `schedule_upgrade`.
///
/// Corresponds to the `BytesN<32>` returned by `Timelock::schedule` / computed
/// by `Timelock::hash_operation` on the OZ contract
/// (`packages/governance/src/timelock/storage.rs:403`, SHA `a9c4216`).
///
/// # Redaction
///
/// `redacted()` exposes first-8-last-8 hex (16 + 16 = 32 hex chars) for
/// operator-facing log output. Operation IDs are public on-chain so `to_hex()`
/// (64-char full hex) is used in the audit log `operation_id_full_hex` field;
/// no PII is present.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelockOperationId {
    inner: [u8; 32],
}

impl TimelockOperationId {
    /// Constructs a `TimelockOperationId` from a raw 32-byte array.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_smart_account::timelock::TimelockOperationId;
    /// let id = TimelockOperationId::from_bytes([0u8; 32]);
    /// assert_eq!(id.to_hex().len(), 64);
    /// ```
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { inner: bytes }
    }

    /// Returns the full 64-character lowercase hex representation.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.inner)
    }

    /// Returns the redacted form: first-8-last-8 hex chars (32 chars total).
    ///
    /// Used in log messages and error fields. Only first-8-last-8 hex is exposed.
    #[must_use]
    pub fn redacted(&self) -> String {
        let hex = self.to_hex();
        format!("{}...{}", &hex[..8], &hex[hex.len() - 8..])
    }

    /// Returns a reference to the raw 32-byte array.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.inner
    }
}

/// The operation a [`schedule_upgrade`] call schedules.
///
/// A successful call returns it, and so does a [`TimelockScheduleError`] that
/// follows the signature.
///
/// Carries both the on-chain operation identifier and the 32-byte salt that was
/// supplied to the OZ `schedule` call. The salt is derived non-deterministically
/// at schedule time (`sha256(request_id_bytes || timestamp_nanos_be)`) and is not
/// stored on-chain. The caller MUST persist it: it cannot be recomputed later and
/// is required by the matching `execute` and `cancel` calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledTimelockOperation {
    /// On-chain operation identifier returned by `Timelock::schedule`.
    pub operation_id: TimelockOperationId,
    /// 32-byte salt supplied to `Timelock::schedule`.
    ///
    /// Must be passed verbatim to the matching `execute` or `cancel` call.
    /// Non-deterministic and not stored anywhere; record it at schedule time.
    pub salt: [u8; 32],
}

/// Error of [`schedule_upgrade`].
///
/// `Display` is that of `error`. `Debug` shows the operation ID in its
/// redacted form and leaves out the salt.
#[derive(thiserror::Error)]
#[error("{error}")]
pub struct TimelockScheduleError {
    /// The failure.
    #[source]
    pub error: SaError,
    /// The operation of the signed transaction, present whenever
    /// [`SaError::signed_request`] of `error` is.
    ///
    /// The transaction can have landed or land later, and `execute` then needs
    /// the salt, so the caller MUST persist it.
    pub operation: Option<ScheduledTimelockOperation>,
}

impl std::fmt::Debug for TimelockScheduleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let operation_id = self.operation.as_ref().map(|o| o.operation_id.redacted());
        f.debug_struct("TimelockScheduleError")
            .field("error", &self.error)
            .field("operation_id", &operation_id)
            .finish_non_exhaustive()
    }
}

/// A failure before the signature, which leaves no operation to report.
impl From<SaError> for TimelockScheduleError {
    fn from(error: SaError) -> Self {
        Self {
            error,
            operation: None,
        }
    }
}

/// View of an operation's state, enriched with current-ledger context.
///
/// Returned by `query_operation_state_cross_rpc` and used by `list_pending`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimelockOperationStateView {
    /// Operation has not been scheduled (`UNSET_LEDGER`).
    Unset,
    /// Operation is scheduled and the delay period has not yet passed.
    Waiting {
        /// Ledger at which the operation becomes `Ready`.
        ready_ledger: u32,
        /// Current ledger sequence at the time of the query.
        current_ledger: u32,
    },
    /// Operation is ready to be executed.
    Ready {
        /// Ledger at which the operation became `Ready`.
        ready_ledger: u32,
        /// Current ledger sequence at the time of the query.
        current_ledger: u32,
    },
    /// Operation has been executed (`DONE_LEDGER`).
    Done,
}

/// A pending timelock operation returned by [`list_pending`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PendingTimelockOperation {
    /// The operation identifier.
    pub operation_id: TimelockOperationId,
    /// The current state of the operation.
    pub state: TimelockOperationStateView,
    /// The timelock contract address.
    pub timelock_contract: ScAddress,
    /// The `request_id` from the `SaTimelockScheduled` audit row that originated
    /// this operation.
    pub scheduled_at_request_id: String,
}

// ── Builder-pattern argument structs ─────────────────────────────────────────
//
// Each public timelock function takes a single `*Args` struct with named builder
// fields (via [`bon::Builder`]), mirroring the `SubmitInvokeArgs` pattern in
// `submit.rs` and keeping call sites free of positional-argument ordering
// constraints.

/// Arguments for [`schedule_upgrade`].
///
/// Construct via the [`bon::Builder`]-generated `.builder()` method.
#[derive(bon::Builder)]
#[non_exhaustive]
pub struct TimelockScheduleArgs<'a> {
    /// Charges the intent before its first signature.
    pub submission_recorder: &'a dyn stellar_agent_network::SubmissionRecorder,
    /// C-strkey of the timelock controller contract.
    pub timelock_contract_strkey: &'a str,
    /// C-strkey of the target contract to invoke when the operation executes.
    pub target_strkey: &'a str,
    /// Name of the target function to invoke.
    pub function: &'a str,
    /// Soroban `ScVal` arguments passed to the target function at execute time.
    #[builder(default)]
    pub args: Vec<ScVal>,
    /// 32-byte predecessor operation ID. Pass `[0u8; 32]` for no predecessor.
    #[builder(default)]
    pub predecessor: [u8; 32],
    /// Minimum delay in ledgers before the operation can be executed.
    pub delay_ledgers: u32,
    /// Signer holding the proposer role on the timelock contract.
    pub signer: &'a (dyn Signer + Send + Sync),
    /// Primary Soroban RPC URL (simulate + submit).
    pub primary_rpc_url: &'a str,
    /// Secondary Soroban RPC URL: the ledger witness of the signature and the
    /// second endpoint of `cross_confirm_event`.
    ///
    /// Must be on a host other than the primary's and serve the same
    /// network; signing refuses otherwise.
    pub secondary_rpc_url: &'a str,
    /// Stellar network passphrase.
    pub network_passphrase: &'a str,
    /// Audit-log writer.
    pub audit_writer: &'a Arc<Mutex<AuditWriter>>,
    /// Per-request correlation identifier.
    pub request_id: &'a str,
}

/// Arguments for [`cancel`].
///
/// Construct via the [`bon::Builder`]-generated `.builder()` method.
#[derive(bon::Builder)]
#[non_exhaustive]
pub struct TimelockCancelArgs<'a> {
    /// Charges the intent before its first signature.
    pub intent_admission: &'a stellar_agent_network::NoValueAdmission,
    /// C-strkey of the timelock controller contract.
    pub timelock_contract_strkey: &'a str,
    /// The operation identifier to cancel (must be in `Pending` state).
    pub operation_id: &'a TimelockOperationId,
    /// Signer holding the canceller role on the timelock contract.
    pub signer: &'a (dyn Signer + Send + Sync),
    /// Primary Soroban RPC URL (simulate + submit).
    pub primary_rpc_url: &'a str,
    /// Secondary Soroban RPC URL: the ledger witness of the signature and the
    /// second endpoint of `cross_confirm_event`.
    ///
    /// Must be on a host other than the primary's and serve the same
    /// network; signing refuses otherwise.
    pub secondary_rpc_url: &'a str,
    /// Stellar network passphrase.
    pub network_passphrase: &'a str,
    /// Audit-log writer.
    pub audit_writer: &'a Arc<Mutex<AuditWriter>>,
    /// Per-request correlation identifier.
    pub request_id: &'a str,
}

/// Arguments for [`execute`].
///
/// Construct via the [`bon::Builder`]-generated `.builder()` method.
#[derive(bon::Builder)]
#[non_exhaustive]
pub struct TimelockExecuteArgs<'a> {
    /// C-strkey of the timelock controller contract.
    pub timelock_contract_strkey: &'a str,
    /// C-strkey of the target contract (must match the scheduled operation).
    pub target_strkey: &'a str,
    /// Name of the target function (must match the scheduled operation).
    pub function: &'a str,
    /// Soroban `ScVal` arguments (must match the scheduled operation).
    #[builder(default)]
    pub args: Vec<ScVal>,
    /// 32-byte predecessor operation ID (must match scheduled; `[0u8; 32]` for none).
    #[builder(default)]
    pub predecessor: [u8; 32],
    /// 32-byte salt used when the operation was scheduled.
    pub salt: [u8; 32],
    /// Signer holding the executor role on the timelock contract.
    pub signer: &'a (dyn Signer + Send + Sync),
    /// Primary Soroban RPC URL (simulate + submit).
    pub primary_rpc_url: &'a str,
    /// Secondary Soroban RPC URL: the ledger witness of the signature, the
    /// cross-RPC state pre-check and the event confirmation.
    ///
    /// Must be on a host other than the primary's and serve the same
    /// network; signing refuses otherwise.
    pub secondary_rpc_url: &'a str,
    /// Stellar network passphrase.
    pub network_passphrase: &'a str,
    /// Audit-log writer.
    pub audit_writer: &'a Arc<Mutex<AuditWriter>>,
    /// Per-request correlation identifier.
    pub request_id: &'a str,
    /// Caller-supplied operation identifier for pre-flight state check and
    /// mismatch validation.
    ///
    /// When `Some`, the state is queried FIRST (before `simulate_hash_operation`)
    /// to skip the hash round-trip for non-Ready ops. Pass `None` when no prior
    /// ID is available; state check is deferred to after hash derivation.
    pub expected_operation_id: Option<&'a TimelockOperationId>,
    /// Records an execution's signed transaction and settles its outcome.
    pub submission_recorder: &'a dyn stellar_agent_network::SubmissionRecorder,
}

// ── Salt derivation ───────────────────────────────────────────────────────────

/// Derives a non-deterministic 32-byte salt for a timelock schedule call.
///
/// Salt = `sha256(request_id_bytes || timestamp_nanos_be)`.
///
/// Two calls with different `request_id` values (or different wall-clock times)
/// produce different salts, ensuring that identical `(target, function, args,
/// predecessor)` arguments schedule DIFFERENT operations with distinct IDs.
///
/// # Security
///
/// Salt non-determinism prevents operation-ID collisions from a replayed
/// schedule request. The `request_id` component anchors the salt to the
/// specific scheduling invocation; the `timestamp_nanos_be` component adds
/// entropy independent of the caller.
///
/// # Test-helper visibility
///
/// Production code calls `derive_schedule_salt_impl` (private, always compiled).
/// External test consumers access the public wrapper `derive_schedule_salt` via
/// the `#[cfg(any(test, feature = "test-helpers"))]`-gated re-export in `src/lib.rs`.
/// Test-only public helpers are feature-gated, never a `#[doc(hidden)] pub fn`
/// without a feature gate. The private `_impl` splits compilation from
/// exposure so the production call site never depends on the `test-helpers`
/// feature flag.
fn derive_schedule_salt_impl(request_id: &str, timestamp_nanos: u128) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(request_id.as_bytes());
    hasher.update(timestamp_nanos.to_be_bytes());
    hasher.finalize().into()
}

/// Feature-gated public wrapper around `derive_schedule_salt_impl`.
///
/// Exposes the internal salt-derivation logic for adversarial fixture tests
/// that must call the function directly so hashing-order refactors are caught
/// at compile time.  Only compiled when the `test-helpers` feature is active
/// or in `#[cfg(test)]` builds.
///
/// See the rustdoc on `derive_schedule_salt_impl` for the algorithm.
#[cfg(any(test, feature = "test-helpers"))]
pub fn derive_schedule_salt(request_id: &str, timestamp_nanos: u128) -> [u8; 32] {
    derive_schedule_salt_impl(request_id, timestamp_nanos)
}

// ── OZ error code → failure reason mappers ───────────────────────────────────

/// Maps an OZ Timelock wire error string to a [`TimelockScheduleFailureReason`].
///
/// OZ contract error codes are embedded in simulation error strings as numeric
/// suffixes (e.g., `"Error(Contract, #4004)"` or `"HostError: Value(Status(ContractError(4004)))"`).
/// This parser extracts the numeric code and maps it to the typed enum.
fn classify_schedule_error(sim_error: &str) -> TimelockScheduleFailureReason {
    let oz_code = extract_oz_error_code(sim_error);
    if oz_code == Some(OzTimelockError::Unauthorized as u32) {
        TimelockScheduleFailureReason::Unauthorized
    } else if oz_code == Some(OzTimelockError::OperationAlreadyScheduled as u32) {
        TimelockScheduleFailureReason::OperationAlreadyScheduled
    } else if oz_code == Some(OzTimelockError::InsufficientDelay as u32) {
        TimelockScheduleFailureReason::InsufficientDelay
    } else if sim_error.contains("simulation") || sim_error.contains("simulate") {
        TimelockScheduleFailureReason::SimulationFailed
    } else {
        TimelockScheduleFailureReason::Other
    }
}

/// Maps an OZ Timelock wire error string to a [`TimelockCancelFailureReason`].
///
/// # Canonical failure mode
///
/// `Timelock::cancel` delegates to `cancel_operation` in
/// `packages/governance/src/timelock/storage.rs:376-378` (SHA `a9c4216`),
/// which panics with `TimelockError::InvalidOperationState` (code 4002) when
/// the operation is not in the `Pending` state. An unscheduled operation has
/// `ready_ledger == UNSET_LEDGER (0)` and `is_operation_pending` returns `false`
/// → code 4002 fires. Code 4006 (`OperationNotScheduled`) is NOT reachable
/// from the canonical OZ cancel path.
fn classify_cancel_error(sim_error: &str) -> TimelockCancelFailureReason {
    match extract_oz_error_code(sim_error) {
        Some(c) if c == OzTimelockError::Unauthorized as u32 => {
            TimelockCancelFailureReason::Unauthorized
        }
        Some(c) if c == OzTimelockError::InvalidOperationState as u32 => {
            TimelockCancelFailureReason::InvalidOperationState
        }
        _ if sim_error.contains("simulation") || sim_error.contains("simulate") => {
            TimelockCancelFailureReason::SimulationFailed
        }
        _ => TimelockCancelFailureReason::Other,
    }
}

/// Maps an OZ Timelock wire error string to a [`TimelockExecuteFailureReason`].
fn classify_execute_error(sim_error: &str) -> TimelockExecuteFailureReason {
    match extract_oz_error_code(sim_error) {
        Some(c) if c == OzTimelockError::InvalidOperationState as u32 => {
            TimelockExecuteFailureReason::InvalidOperationState
        }
        Some(c) if c == OzTimelockError::UnexecutedPredecessor as u32 => {
            TimelockExecuteFailureReason::UnexecutedPredecessor
        }
        _ if sim_error.contains("simulation") || sim_error.contains("simulate") => {
            TimelockExecuteFailureReason::SimulationFailed
        }
        _ => TimelockExecuteFailureReason::Other,
    }
}

// ── Submission error mappers ─────────────────────────────────────────────────

/// Whether a refusal raised before anything was signed keeps its own wire code
/// through every timelock mapper. Pre-signing refusals retain their wire codes
/// across timelock verbs so operators receive the same actionable reason.
fn keeps_its_wire_code(e: &SaError) -> bool {
    matches!(
        e.inner(),
        SaError::MainnetWriteForbidden
            | SaError::TotalEpochUnavailable { .. }
            | SaError::TotalEpochStale
            | SaError::TotalEpochRetired
            | SaError::PolicyDenied { .. }
            | SaError::IntentRecordUnavailable { .. }
            | SaError::IntentBindingMismatch { .. }
            | SaError::LedgerWitnessUnavailable { .. }
            | SaError::LedgerWitnessMismatch { .. }
    )
}

#[cfg(any(test, feature = "test-helpers"))]
pub(crate) fn total_intent_error_routes(error: &stellar_agent_core::WalletError) -> Vec<SaError> {
    let mapped = || crate::submit::map_admission_error(error, "intent-total");
    vec![
        schedule_submit_error(mapped(), "検証-é"),
        cancel_submit_error(mapped(), "検証-é"),
        execute_submit_error(mapped(), "検証-é"),
    ]
}

/// Maps a failure of the `schedule` submission into the schedule error surface.
///
/// Mainnet, policy, intent, and ledger witness refusals keep their codes.
/// Every other error becomes
/// [`SaError::TimelockScheduleFailed`], classified from its text error.
fn schedule_submit_error(e: impl Into<TimelockSubmitFailure>, request_id: &str) -> SaError {
    let f = e.into();
    if keeps_its_wire_code(f.text_error()) {
        return f.into_shown();
    }

    let reason = f.text_error().inner().to_string();
    let classified = classify_schedule_error(&reason);
    shown_failure(f, &reason, |redacted_reason| {
        SaError::TimelockScheduleFailed {
            failure_reason: classified,
            redacted_reason,
            request_id: request_id.to_owned(),
        }
    })
}

/// Classify the original error and carry its signed request through the timelock code change.
fn shown_failure(
    f: TimelockSubmitFailure,
    reason: &str,
    build: impl FnOnce(String) -> SaError,
) -> SaError {
    let described = f.is_described();
    let shown = f.into_shown();
    let mapped = build(if described {
        shown.inner().to_string()
    } else {
        augment_with_oz_error_name(reason)
    });
    shown.with_inner(mapped)
}

/// Maps a failure of the `cancel` submission into the cancel error surface.
///
/// Mainnet, policy, intent, and ledger witness refusals keep their codes.
/// Every other error becomes
/// [`SaError::TimelockCancelFailed`], classified from its text error. For
/// [`TimelockCancelFailureReason::InvalidOperationState`] the reason ends with
/// the check on `operation_id`.
fn cancel_submit_error(e: impl Into<TimelockSubmitFailure>, request_id: &str) -> SaError {
    let f = e.into();
    if keeps_its_wire_code(f.text_error()) {
        return f.into_shown();
    }

    let reason = f.text_error().inner().to_string();
    let classified = classify_cancel_error(&reason);
    shown_failure(f, &reason, |mut redacted_reason| {
        if classified == TimelockCancelFailureReason::InvalidOperationState {
            redacted_reason.push_str("; operation_id must identify a pending scheduled operation");
        }
        SaError::TimelockCancelFailed {
            failure_reason: classified,
            redacted_reason,
            request_id: request_id.to_owned(),
        }
    })
}

/// Maps a failure of the `execute` submission into the execute error surface.
///
/// Unresolved submissions, mainnet, policy, intent, and ledger witness refusals
/// keep their codes. Every other error becomes [`SaError::TimelockExecuteFailed`],
/// classified from its text error.
fn execute_submit_error(e: impl Into<TimelockSubmitFailure>, request_id: &str) -> SaError {
    let f = e.into();
    if matches!(f.text_error().inner(), SaError::SubmissionUnresolved { .. })
        || keeps_its_wire_code(f.text_error())
    {
        return f.into_shown();
    }

    let reason = f.text_error().inner().to_string();
    let classified = classify_execute_error(&reason);
    shown_failure(f, &reason, |redacted_reason| {
        SaError::TimelockExecuteFailed {
            failure_reason: classified,
            redacted_reason,
            request_id: request_id.to_owned(),
        }
    })
}

/// Extracts the numeric error code from an OZ contract simulation error string.
///
/// Matches patterns like `"#4004"` or `"ContractError(4004)"` in the error
/// message produced by Soroban RPC when the OZ contract panics with a
/// `contracterror`.
fn extract_oz_error_code(error: &str) -> Option<u32> {
    // Pattern: "#4004" (Soroban RPC canonical form per stellar-rpc 26.x)
    if let Some(pos) = error.find('#') {
        let rest = &error[pos + 1..];
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if end > 0
            && let Ok(n) = rest[..end].parse::<u32>()
        {
            return Some(n);
        }
    }
    // Pattern: "ContractError(4004)"
    if let Some(pos) = error.find("ContractError(") {
        let rest = &error[pos + "ContractError(".len()..];
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if end > 0
            && let Ok(n) = rest[..end].parse::<u32>()
        {
            return Some(n);
        }
    }
    None
}

// ── Cross-RPC operation state query ──────────────────────────────────────────

/// Queries `get_operation_ledger` via primary and secondary RPCs concurrently
/// and returns the agreed-upon state view.
///
/// Each RPC call is a read-only simulate of
/// `get_operation_ledger(operation_id)` on the timelock contract.
/// Both RPCs must agree on the `ready_ledger` value. While the two values
/// differ, one RPC can be a ledger behind, so the pair is read again every
/// [`RECHECK_INTERVAL`] until `deadline`. The check compares values, not
/// ledgers: two RPCs that are both behind agree on an old state.
///
/// # Errors
///
/// - [`SaError::NetworkRpcDivergence`]: primary and secondary RPCs still
///   return different `ready_ledger` values for the same `operation_id` at
///   `deadline`.
/// - [`SaError::DeploymentFailed`]: RPC query or parse failure, returned
///   without another read.
async fn query_operation_state_cross_rpc(
    primary: &StellarRpcClient,
    secondary: &StellarRpcClient,
    timelock_contract_strkey: &str,
    operation_id: &TimelockOperationId,
    network_passphrase: &str,
    deadline: tokio::time::Instant,
    request_id: &str,
) -> Result<TimelockOperationStateView, SaError> {
    loop {
        let (primary_ledger, secondary_ledger) = tokio::join!(
            query_operation_ready_ledger(
                primary,
                timelock_contract_strkey,
                operation_id,
                network_passphrase,
                deadline
            ),
            query_operation_ready_ledger(
                secondary,
                timelock_contract_strkey,
                operation_id,
                network_passphrase,
                deadline
            ),
        );

        let primary_val = primary_ledger.map_err(|e| SaError::DeploymentFailed {
            phase: "simulate",
            redacted_reason: format!("primary RPC timelock state query failed: {e}"),
        })?;
        let secondary_val = secondary_ledger.map_err(|e| SaError::DeploymentFailed {
            phase: "simulate",
            redacted_reason: format!("secondary RPC timelock state query failed: {e}"),
        })?;

        if primary_val == secondary_val {
            return Ok(ready_ledger_to_state_view(primary_val));
        }

        sleep_before_next_poll(RECHECK_INTERVAL, deadline).await;
        if tokio::time::Instant::now() >= deadline {
            // Each side's digest is the SHA-256 of its `ready_ledger` value.
            return Err(timelock_rpc_divergence(
                &Sha256::digest(primary_val.to_be_bytes()),
                &Sha256::digest(secondary_val.to_be_bytes()),
                timelock_contract_strkey,
                request_id,
            ));
        }
    }
}

/// The divergence of the two endpoints' views of the timelock contract, from
/// the SHA-256 digest of each view.
///
/// The forensic spine carries the first 8 bytes of each digest as 16 hex
/// chars.
fn timelock_rpc_divergence(
    primary_digest: &[u8],
    secondary_digest: &[u8],
    timelock_contract_strkey: &str,
    request_id: &str,
) -> SaError {
    SaError::NetworkRpcDivergence {
        rule_id: None,
        smart_account_redacted: RedactedStrkey::from_full(timelock_contract_strkey),
        primary_view_digest_first8: hex::encode(&primary_digest[..8]),
        secondary_view_digest_first8: hex::encode(&secondary_digest[..8]),
        request_id: request_id.to_owned(),
    }
}

/// Converts the raw `ready_ledger` storage value to a `TimelockOperationStateView`.
///
/// Per OZ `packages/governance/src/timelock/storage.rs:116-126` (SHA `a9c4216`):
/// - `ready_ledger == UNSET_LEDGER (0)` → `Unset`.
/// - `ready_ledger == DONE_LEDGER (1)` → `Done`.
/// - `ready_ledger > current_ledger` → `Waiting`.
/// - `ready_ledger <= current_ledger` → `Ready`.
///
/// The `current_ledger` field in `Waiting` and `Ready` is set to 0 in the
/// offline path (no live ledger sequence available without an additional RPC
/// call). The `list_pending` path supplies the primary RPC's latest ledger.
fn ready_ledger_to_state_view(ready_ledger: u32) -> TimelockOperationStateView {
    // We cannot fetch `current_ledger` in this helper without an additional RPC
    // call. The caller is responsible for enriching the view when needed.
    // For divergence detection, only `ready_ledger` equality matters.
    match ready_ledger {
        UNSET_LEDGER => TimelockOperationStateView::Unset,
        DONE_LEDGER => TimelockOperationStateView::Done,
        _ => {
            // `current_ledger` stays 0 until a caller enriches the view with
            // the latest ledger (`enrich_state_view_with_current_ledger`).
            TimelockOperationStateView::Waiting {
                ready_ledger,
                current_ledger: 0,
            }
        }
    }
}

/// Enriches a `TimelockOperationStateView` with the actual `current_ledger`.
///
/// Converts `Waiting { ready_ledger, current_ledger: 0 }` to either
/// `Waiting` or `Ready` based on whether `current_ledger >= ready_ledger`.
fn enrich_state_view_with_current_ledger(
    state: TimelockOperationStateView,
    current_ledger: u32,
) -> TimelockOperationStateView {
    match state {
        TimelockOperationStateView::Waiting { ready_ledger, .. } => {
            if current_ledger >= ready_ledger {
                TimelockOperationStateView::Ready {
                    ready_ledger,
                    current_ledger,
                }
            } else {
                TimelockOperationStateView::Waiting {
                    ready_ledger,
                    current_ledger,
                }
            }
        }
        other => other,
    }
}

/// Queries the `ready_ledger` raw storage value for an operation from a single RPC.
///
/// Simulates `get_operation_ledger(operation_id)` on the timelock contract.
/// Returns the raw `u32` ready_ledger sentinel value.
///
/// # Parameters
///
/// - `network_passphrase`: threaded from the caller for testnet/mainnet parity.
/// - `deadline`: ends the read when it comes before [`TIMELOCK_READ_TIMEOUT`].
async fn query_operation_ready_ledger(
    rpc: &StellarRpcClient,
    timelock_contract_strkey: &str,
    operation_id: &TimelockOperationId,
    network_passphrase: &str,
    deadline: tokio::time::Instant,
) -> Result<u32, String> {
    stellar_agent_network::signing::ledger_witness::read_operation_ledger(
        rpc,
        timelock_contract_strkey,
        &operation_id.inner,
        network_passphrase,
        deadline.min(tokio::time::Instant::now() + TIMELOCK_READ_TIMEOUT),
    )
    .await
    .map_err(|error| error.to_string())
}

/// Reason for a contract call whose return value has an unexpected shape.
///
/// The value is untrusted ledger data of unbounded size, so the reason names
/// only its variant through [`scval_variant_name`], never its contents.
fn unexpected_return_reason(call: &str, expected: &str, value: &ScVal) -> String {
    format!(
        "{call} returned unexpected ScVal (expected {expected}): {}",
        scval_variant_name(value)
    )
}

// ── Audit emission helpers ────────────────────────────────────────────────────

/// Redacts a transaction hash to its first 8 and last 8 characters joined by
/// `...`; a hash shorter than 16 characters is returned whole.
fn redact_hash_first8_last8(tx_hash: &str) -> String {
    let hash_len = tx_hash.len();
    if hash_len >= 16 {
        format!("{}...{}", &tx_hash[..8], &tx_hash[hash_len - 8..])
    } else {
        tx_hash.to_owned()
    }
}

/// Emits a `SaTimelockScheduled` audit row.
///
/// # Errors
///
/// Returns [`SaError::TimelockScheduleFailed`] with reason
/// [`TimelockScheduleFailureReason::AuditWriterPoisoned`] if the shared
/// `AuditWriter` mutex is poisoned.
///
/// Write failures (I/O errors on the audit file) are logged as warnings and
/// treated as non-fatal; only mutex poison is a hard fail-CLOSED.
#[allow(
    clippy::too_many_arguments,
    reason = "irreducible audit-field set: mirrors SaTimelockScheduled EventKind shape"
)]
fn emit_scheduled_audit(
    audit_writer: &Arc<Mutex<AuditWriter>>,
    operation_id: &TimelockOperationId,
    timelock_contract_strkey: &str,
    target_strkey: &str,
    function: &str,
    delay_ledgers: u32,
    proposer_strkey: &str,
    schedule_tx_hash: &str,
    request_id: &str,
) -> Result<(), SaError> {
    let entry = AuditEntry::new_sa_timelock_scheduled(
        operation_id.redacted(),
        operation_id.to_hex(),
        RedactedStrkey::from_full(timelock_contract_strkey),
        RedactedStrkey::from_full(target_strkey),
        function,
        delay_ledgers,
        RedactedStrkey::from_full(proposer_strkey),
        redact_hash_first8_last8(schedule_tx_hash),
        None::<&str>, // chain_id: not available in the audit helper scope
        request_id,
    );

    // Fail-CLOSED on mutex poison: do not silently swallow audit failures.
    let mut guard = audit_writer.lock().map_err(|_| {
        tracing::error!(
            request_id = %request_id,
            context = %AuditWriterPoisonContext::TimelockScheduleEmission,
            "audit writer mutex poisoned during SaTimelockScheduled emission"
        );
        SaError::TimelockScheduleFailed {
            failure_reason: TimelockScheduleFailureReason::AuditWriterPoisoned,
            redacted_reason: format!(
                "audit writer poisoned: {}",
                AuditWriterPoisonContext::TimelockScheduleEmission
            ),
            request_id: request_id.to_owned(),
        }
    })?;

    if let Err(e) = guard.write_entry(entry) {
        tracing::warn!(
            request_id = %request_id,
            error = %e,
            "SaTimelockScheduled audit write failed (I/O error)"
        );
    }

    Ok(())
}

/// Emits a `SaTimelockCancelled` audit row.
///
/// # Errors
///
/// Returns [`SaError::TimelockCancelFailed`] with reason
/// [`TimelockCancelFailureReason::AuditWriterPoisoned`] if the shared
/// `AuditWriter` mutex is poisoned.
fn emit_cancelled_audit(
    audit_writer: &Arc<Mutex<AuditWriter>>,
    operation_id: &TimelockOperationId,
    timelock_contract_strkey: &str,
    canceller_strkey: &str,
    cancel_tx_hash: &str,
    request_id: &str,
) -> Result<(), SaError> {
    // Pass operation_id_full_hex so the audit writer can deduplicate exact entries.
    let entry = AuditEntry::new_sa_timelock_cancelled(
        operation_id.redacted(),
        operation_id.to_hex(),
        RedactedStrkey::from_full(timelock_contract_strkey),
        RedactedStrkey::from_full(canceller_strkey),
        redact_hash_first8_last8(cancel_tx_hash),
        None::<&str>, // chain_id: not available in the audit helper scope
        request_id,
    );

    // Fail-CLOSED on mutex poison: do not silently swallow audit failures.
    let mut guard = audit_writer.lock().map_err(|_| {
        tracing::error!(
            request_id = %request_id,
            context = %AuditWriterPoisonContext::TimelockCancelEmission,
            "audit writer mutex poisoned during SaTimelockCancelled emission"
        );
        SaError::TimelockCancelFailed {
            failure_reason: TimelockCancelFailureReason::AuditWriterPoisoned,
            redacted_reason: format!(
                "audit writer poisoned: {}",
                AuditWriterPoisonContext::TimelockCancelEmission
            ),
            request_id: request_id.to_owned(),
        }
    })?;

    if let Err(e) = guard.write_entry(entry) {
        tracing::warn!(
            request_id = %request_id,
            error = %e,
            "SaTimelockCancelled audit write failed (I/O error)"
        );
    }

    Ok(())
}

/// Emits a `SaTimelockExecuted` audit row.
///
/// # Errors
///
/// Returns [`SaError::TimelockExecuteFailed`] with reason
/// [`TimelockExecuteFailureReason::AuditWriterPoisoned`] if the shared
/// `AuditWriter` mutex is poisoned.
fn emit_executed_audit(
    audit_writer: &Arc<Mutex<AuditWriter>>,
    operation_id: &TimelockOperationId,
    timelock_contract_strkey: &str,
    execute_tx_hash: &str,
    request_id: &str,
) -> Result<(), SaError> {
    // Pass operation_id_full_hex so the audit writer can deduplicate exact
    // entries. Open execution names no executor.
    let entry = AuditEntry::new_sa_timelock_executed(
        operation_id.redacted(),
        operation_id.to_hex(),
        RedactedStrkey::from_full(timelock_contract_strkey),
        None,
        redact_hash_first8_last8(execute_tx_hash),
        None::<&str>, // chain_id: not available in the audit helper scope
        request_id,
    );

    // Fail-CLOSED on mutex poison: do not silently swallow audit failures.
    let mut guard = audit_writer.lock().map_err(|_| {
        tracing::error!(
            request_id = %request_id,
            context = %AuditWriterPoisonContext::TimelockExecuteEmission,
            "audit writer mutex poisoned during SaTimelockExecuted emission"
        );
        SaError::TimelockExecuteFailed {
            failure_reason: TimelockExecuteFailureReason::AuditWriterPoisoned,
            redacted_reason: format!(
                "audit writer poisoned: {}",
                AuditWriterPoisonContext::TimelockExecuteEmission
            ),
            request_id: request_id.to_owned(),
        }
    })?;

    if let Err(e) = guard.write_entry(entry) {
        tracing::warn!(
            request_id = %request_id,
            error = %e,
            "SaTimelockExecuted audit write failed (I/O error)"
        );
    }

    Ok(())
}

// ── Event cross-confirmation (event-emission integrity check) ────────────────

/// The OZ timelock event a submission cross-confirms.
#[derive(Clone, Copy, Debug)]
enum TimelockEvent {
    Scheduled,
    Cancelled,
    Executed,
}

impl TimelockEvent {
    /// The event's struct name in the OZ contract (`OperationScheduled`, ...).
    fn name(self) -> &'static str {
        match self {
            Self::Scheduled => "OperationScheduled",
            Self::Cancelled => "OperationCancelled",
            Self::Executed => "OperationExecuted",
        }
    }

    /// The event's first topic: its struct name in snake_case, as the OZ
    /// `#[contractevent]` macro emits it (rs-soroban-sdk
    /// soroban-sdk-macros/src/derive_event.rs:105, `to_snake_case`).
    fn topic(self) -> &'static str {
        match self {
            Self::Scheduled => "operation_scheduled",
            Self::Cancelled => "operation_cancelled",
            Self::Executed => "operation_executed",
        }
    }
}

/// Error type returned by [`cross_confirm_event`].
///
/// Distinguishes between a missing-event failure (maps to `EventConfirmationMissing`
/// in callers) and an RPC-divergence failure (propagated as
/// `SaError::NetworkRpcDivergence`, dual-RPC defence-in-depth).
enum CrossConfirmError {
    /// The expected event was not found in the transaction's contract events (at
    /// least one RPC), or an endpoint's contract events do not decode.
    EventMissing(String),
    /// Primary and secondary RPCs returned divergent event presence for the same tx.
    ///
    /// A compromised primary RPC that accepted `sendTransaction` could return doctored
    /// `getTransaction` events without the expected event, causing the wallet to treat a
    /// successfully-scheduled operation as failed and retry with a new salt (duplicate
    /// ops, fee waste, DoS). Requiring event presence on BOTH RPCs closes this vector.
    ///
    /// Carries `primary_present` / `secondary_present` so the call site can emit a
    /// `SaTimelockDivergencePostSubmit` audit row before propagating the error.
    Divergence {
        sa_err: SaError,
        primary_present: bool,
        secondary_present: bool,
    },
}

/// Verifies that a submitted transaction emitted the expected OZ timelock event
/// on BOTH primary and secondary RPCs concurrently.
///
/// Fetches the transaction via
/// [`StellarRpcClient::await_transaction`] on BOTH RPCs concurrently (via
/// `tokio::join!`), so an RPC that is a ledger behind has until `deadline` to
/// know the transaction. Each answer's per-operation contract events are read
/// from `events.contractEventsXdr` through [`TransactionRecord::contract_events`],
/// decoded under the wallet's untrusted-decode limits. The event read does
/// not depend on the result meta decoding. An event that does not decode is a
/// typed error that fails the cross-confirmation closed as
/// [`CrossConfirmError::EventMissing`] naming the endpoint and the event's
/// position. The expected event MUST be
/// present in BOTH responses, each with status `SUCCESS`. If either RPC fails
/// to confirm the event, or if the two RPCs disagree (event present in primary
/// but not secondary, or vice-versa), returns the appropriate
/// [`CrossConfirmError`].
///
/// For each event in each transaction response, checks:
///
/// 1. The event `contract_id` matches `timelock_contract_strkey` (C-strkey →
///    raw 32-byte hash comparison via stellar-strkey decode).
/// 2. The first topic (`ScVal::Symbol`) equals the OZ snake_case event name
///    (`"operation_scheduled"` / `"operation_cancelled"` / `"operation_executed"`).
///    This is the topic emitted by the `#[contractevent]` macro for the struct
///    name converted to snake_case (OZ mod.rs:382-392 / 433-442 / 479-481, SHA a9c4216;
///    macro derive in rs-soroban-sdk soroban-sdk-macros/src/derive_event.rs:105).
/// 3. The second topic (`ScVal::Bytes`) contains the expected 32-byte operation_id.
///
/// # Event format (OZ timelock-controller v0.7.2, SHA a9c4216)
///
/// | event_kind | topic[0] | topic[1] | topic[2] |
/// |---|---|---|---|
/// | `OperationScheduled` | `Symbol("operation_scheduled")` | `Bytes(id)` | `Address(target)` |
/// | `OperationCancelled` | `Symbol("operation_cancelled")` | `Bytes(id)` | (none) |
/// | `OperationExecuted` | `Symbol("operation_executed")` | `Bytes(id)` | `Address(target)` |
///
/// Reference: OZ `packages/governance/src/timelock/mod.rs:157,221,279` (SHA a9c4216).
///
/// # Cross-RPC divergence digest
///
/// When the two RPCs disagree, the forensic spine encodes each side independently
/// as `SHA-256(tx_hash || event_kind || presence_byte)[..8]` (the first 8 bytes,
/// 16 hex chars). The digest changes per incident, per event kind, and per side,
/// so it carries per-incident forensic signal.
///
/// There is no canonical dual-RPC `getTransaction` primitive for this check;
/// `cross_confirm_event` is wallet-specific defence-in-depth.
///
/// # Errors
///
/// - [`CrossConfirmError::EventMissing`]: event found on neither RPC, the tx
///   fetch of one still fails at `deadline`, or an endpoint's contract events
///   do not decode.
/// - [`CrossConfirmError::Divergence`]: one RPC has the event, and the other
///   knows the transaction without it or does not know the transaction at
///   `deadline`; wraps a [`SaError::NetworkRpcDivergence`].
async fn cross_confirm_event(
    event: TimelockEvent,
    tx_hash: &str,
    expected_operation_id: &TimelockOperationId,
    timelock_contract_strkey: &str,
    [primary_rpc, secondary_rpc]: [&str; 2],
    deadline: tokio::time::Instant,
    request_id: &str,
) -> Result<(), CrossConfirmError> {
    let event_kind = event.name();

    // Parse the contract_id bytes once; shared between both RPC checks.
    // Fail-CLOSED on malformed C-strkey rather than falling back to zero-hash,
    // which would silently match any event with zero contract_id.
    let expected_contract_bytes: [u8; 32] =
        stellar_strkey::Contract::from_string(timelock_contract_strkey)
            .map(|c| c.0)
            .map_err(|e| {
                CrossConfirmError::EventMissing(format!(
                    "invalid timelock C-strkey for event confirmation: {e:?}"
                ))
            })?;

    let build_server = |url: &str| {
        StellarRpcClient::new(url)
            .map_err(|e| format!("RPC Client construction for event confirmation failed: {e}"))
    };

    let primary_server = build_server(primary_rpc).map_err(CrossConfirmError::EventMissing)?;
    let secondary_server = build_server(secondary_rpc).map_err(CrossConfirmError::EventMissing)?;

    let tx_hash_bytes: [u8; 32] = hex::decode(tx_hash)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| {
            CrossConfirmError::EventMissing(format!("invalid tx_hash hex: {tx_hash}"))
        })?;
    let tx_hash_xdr = Hash(tx_hash_bytes);

    // Fetch the transaction from both RPCs concurrently.
    let (primary_result, secondary_result) = tokio::join!(
        primary_server.await_transaction(&tx_hash_xdr, deadline),
        secondary_server.await_transaction(&tx_hash_xdr, deadline),
    );

    let primary_record =
        primary_result.map_err(|e| CrossConfirmError::EventMissing(format!("primary {e}")))?;
    let secondary_record =
        secondary_result.map_err(|e| CrossConfirmError::EventMissing(format!("secondary {e}")))?;

    // Check event presence on both RPCs. Contract events that do not decode
    // fail the confirmation closed.
    let primary_found = event_present_in_record(
        &primary_record,
        &expected_contract_bytes,
        event.topic(),
        expected_operation_id,
    )
    .map_err(|e| {
        CrossConfirmError::EventMissing(format!("primary contract events do not decode: {e}"))
    })?;
    let secondary_found = event_present_in_record(
        &secondary_record,
        &expected_contract_bytes,
        event.topic(),
        expected_operation_id,
    )
    .map_err(|e| {
        CrossConfirmError::EventMissing(format!("secondary contract events do not decode: {e}"))
    })?;

    match (primary_found, secondary_found) {
        (true, true) => {
            tracing::debug!(
                tx_hash = %&tx_hash[..tx_hash.len().min(TX_HASH_LOG_PREFIX_LEN)],
                event_kind = %event_kind,
                operation_id = %expected_operation_id.redacted(),
                "timelock: cross-confirmed event on both RPCs"
            );
            Ok(())
        }
        (true, false) => {
            // (true, false): primary confirms the event; secondary does not.
            // Compromised secondary, or one still behind the ledger close at the deadline.
            // Divergence: fail-CLOSED.
            Err(CrossConfirmError::Divergence {
                sa_err: make_event_confirm_divergence_error(
                    true,  // primary_present
                    false, // secondary_present
                    tx_hash,
                    event_kind,
                    timelock_contract_strkey,
                    request_id,
                ),
                primary_present: true,
                secondary_present: false,
            })
        }
        (false, true) => {
            // (false, true): primary drops the event; secondary confirms it.
            // Most likely scenario: a compromised primary that accepted `sendTransaction`
            // but doctored `getTransaction` events to omit the event. Fail-CLOSED.
            Err(CrossConfirmError::Divergence {
                sa_err: make_event_confirm_divergence_error(
                    false, // primary_present
                    true,  // secondary_present
                    tx_hash,
                    event_kind,
                    timelock_contract_strkey,
                    request_id,
                ),
                primary_present: false,
                secondary_present: true,
            })
        }
        (false, false) => {
            // Event not found on either RPC.
            let tx_redacted = redact_hash_first8_last8(tx_hash);
            Err(CrossConfirmError::EventMissing(format!(
                "event '{event_kind}' with operation_id {} not found in the contract events of tx {tx_redacted} \
                 (checked primary and secondary RPCs)",
                expected_operation_id.redacted()
            )))
        }
    }
}

/// Constructs a `SaError::NetworkRpcDivergence` for [`cross_confirm_event`] divergence.
///
/// Each side's digest is `SHA-256(tx_hash_bytes || event_kind_bytes || presence_byte)`:
///
/// - `tx_hash_bytes`: the raw UTF-8 bytes of the submitted transaction hash.
/// - `event_kind_bytes`: the raw UTF-8 bytes of the OZ PascalCase event name
///   (e.g. `"OperationCancelled"`).
/// - `presence_byte`: `0x01` if the event was found on that RPC; `0x00` if absent.
///
/// The digest changes per incident (different tx hash), per event kind, and per side,
/// so the forensic spine carries meaningful signal.
/// Each side's digest is computed independently from its own `presence_byte`,
/// and [`timelock_rpc_divergence`] keeps its first 8 bytes (16 hex chars).
///
/// `primary_present` and `secondary_present` are asymmetric: the caller passes the
/// direction so the digest fields are ordered consistently: primary digest first, secondary
/// digest second.
fn make_event_confirm_divergence_error(
    primary_present: bool,
    secondary_present: bool,
    tx_hash: &str,
    event_kind: &str,
    timelock_contract_strkey: &str,
    request_id: &str,
) -> SaError {
    // Digest input: tx_hash || event_kind || presence_byte.
    // Each side hashed independently so the digest reflects its own view.
    let compute_digest = |present: bool| {
        let mut hasher = Sha256::new();
        hasher.update(tx_hash.as_bytes());
        hasher.update(event_kind.as_bytes());
        hasher.update([u8::from(present)]);
        hasher.finalize()
    };
    timelock_rpc_divergence(
        &compute_digest(primary_present),
        &compute_digest(secondary_present),
        timelock_contract_strkey,
        request_id,
    )
}

/// Emits a [`stellar_agent_core::audit_log::schema::EventKind::SaTimelockDivergencePostSubmit`]
/// audit row when [`cross_confirm_event`] returns `Divergence` on a timelock path.
///
/// The on-chain op may have landed; this forensic row captures what the two RPCs observed
/// so the operator can reconcile the ledger state.  Write failures are warn-logged but
/// never propagated: divergence emission is best-effort (the error is the primary signal).
///
/// # Redaction
///
/// `smart_account_redacted` is the timelock contract address redacted to first-5-last-5;
/// `operation_id_redacted` is the operation ID redacted form; `tx_hash_redacted` is
/// first-8-last-8 hex of the transaction hash.
#[allow(clippy::too_many_arguments)]
fn emit_timelock_divergence_audit(
    audit_writer: &Arc<Mutex<AuditWriter>>,
    timelock_contract_strkey: &str,
    operation_id: &TimelockOperationId,
    tx_hash: &str,
    path: &str,
    primary_present: bool,
    secondary_present: bool,
    request_id: &str,
) {
    let entry = AuditEntry::new_sa_timelock_divergence_post_submit(
        RedactedStrkey::from_full(timelock_contract_strkey),
        operation_id.redacted(),
        redact_hash_first8_last8(tx_hash),
        path,
        primary_present,
        secondary_present,
        None::<&str>, // chain_id: not available in the audit helper scope
        request_id,
    );

    match audit_writer.lock() {
        Ok(mut guard) => {
            if let Err(e) = guard.write_entry(entry) {
                tracing::warn!(
                    error = %e,
                    path = %path,
                    "timelock divergence audit write failed"
                );
            }
        }
        Err(_poison) => {
            tracing::warn!(
                target: "stellar_agent::audit",
                path = %path,
                "audit-writer mutex poisoned; SaTimelockDivergencePostSubmit row dropped"
            );
        }
    }
}

/// Checks whether the expected timelock event is present in a `getTransaction` answer.
///
/// Returns `Ok(true)` if the event with the given `expected_topic_symbol` (snake_case),
/// matching `expected_contract_bytes`, and carrying the expected `operation_id` bytes
/// in `topic[1]` is found in the answer's contract events. Returns `Ok(false)` if the
/// answer's status is not `SUCCESS`, it carries no events or the event is absent.
///
/// Used by [`cross_confirm_event`] to check both primary and secondary RPC answers
/// independently before comparing them.
///
/// # Errors
///
/// The typed decode error from [`TransactionRecord::contract_events`] when any
/// contract event in a `SUCCESS` answer does not decode.
fn event_present_in_record(
    record: &TransactionRecord,
    expected_contract_bytes: &[u8; 32],
    expected_topic_symbol: &str,
    expected_operation_id: &TimelockOperationId,
) -> Result<bool, stellar_agent_core::error::NetworkError> {
    if record.status() != "SUCCESS" {
        return Ok(false);
    }

    // Vec<Vec<ContractEvent>>: outer = per-op, inner = events for that op.
    let contract_events_by_op = record.contract_events()?;

    // Flatten across all operations (we expect exactly one InvokeHostFunction op).
    for events_for_op in &contract_events_by_op {
        for event in events_for_op {
            let contract_id_matches = event
                .contract_id
                .as_ref()
                .is_some_and(|hash| hash.0.0 == *expected_contract_bytes);
            if !contract_id_matches {
                continue;
            }

            // Destructure the ContractEvent body.
            let ContractEventBody::V0(ContractEventV0 { topics, data: _ }) = &event.body;
            let topics_slice = topics.as_slice();

            // topic[0] must be ScVal::Symbol matching the expected snake_case name.
            let Some(ScVal::Symbol(sym)) = topics_slice.first() else {
                continue;
            };
            let sym_str = std::str::from_utf8(sym.as_slice()).unwrap_or("");
            if sym_str != expected_topic_symbol {
                continue;
            }

            // topic[1] must be ScVal::Bytes containing the 32-byte operation_id.
            let Some(ScVal::Bytes(op_id_bytes)) = topics_slice.get(1) else {
                continue;
            };
            if op_id_bytes.as_slice() == expected_operation_id.as_bytes() {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

// ── Operation encoding ────────────────────────────────────────────────────────

/// The timelock verb whose simulation failure an operation's encoding or hash
/// derivation reports.
#[derive(Clone, Copy, Debug)]
enum TimelockVerb {
    Schedule,
    Execute,
}

impl TimelockVerb {
    /// The verb's simulation failure with `redacted_reason`.
    fn simulation_failed(self, redacted_reason: String, request_id: &str) -> SaError {
        match self {
            Self::Schedule => SaError::TimelockScheduleFailed {
                failure_reason: TimelockScheduleFailureReason::SimulationFailed,
                redacted_reason,
                request_id: request_id.to_owned(),
            },
            Self::Execute => SaError::TimelockExecuteFailed {
                failure_reason: TimelockExecuteFailureReason::SimulationFailed,
                redacted_reason,
                request_id: request_id.to_owned(),
            },
        }
    }
}

/// The timelock contract and the encoded arguments that identify one
/// operation.
struct TimelockOperation {
    /// The timelock contract.
    timelock: ScAddress,
    /// `target`, `function`, `args`, `predecessor` and `salt`, the leading
    /// parameters of the OZ `schedule` and `execute` calls and the parameters
    /// of `hash_operation`, in that order (mod.rs:98-108, SHA a9c4216).
    arguments: [ScVal; 5],
}

/// Encodes the timelock contract and the operation of `target_strkey`,
/// `function`, `args`, `predecessor` and `salt`.
///
/// # Errors
///
/// The reason an address, the function symbol or an argument does not encode.
fn encode_operation(
    timelock_contract_strkey: &str,
    target_strkey: &str,
    function: &str,
    args: &[ScVal],
    predecessor: &[u8; 32],
    salt: &[u8; 32],
) -> Result<TimelockOperation, String> {
    let timelock = parse_c_strkey_to_smart_account(timelock_contract_strkey)
        .map_err(|e| format!("timelock address parse failed: {e:?}"))?;
    let target = parse_c_strkey_to_smart_account(target_strkey)
        .map_err(|e| format!("target address parse failed: {e:?}"))?;
    let function = ScSymbol::try_from(function)
        .map_err(|e| format!("function symbol encoding failed: {e:?}"))?;
    let args: VecM<ScVal> = args
        .to_vec()
        .try_into()
        .map_err(|e| format!("target-function args VecM encoding failed: {e:?}"))?;
    let bytes = |label: &str, value: &[u8; 32]| {
        value
            .to_vec()
            .try_into()
            .map(|value| ScVal::Bytes(ScBytes(value)))
            .map_err(|e| format!("{label} ScBytes failed: {e:?}"))
    };
    Ok(TimelockOperation {
        timelock,
        arguments: [
            ScVal::Address(target),
            ScVal::Symbol(function),
            ScVal::Vec(Some(ScVec(args))),
            bytes("predecessor", predecessor)?,
            bytes("salt", salt)?,
        ],
    })
}

// ── Soroban function name constants ──────────────────────────────────────────
// OZ timelock-controller function names from examples/timelock-controller/src/contract.rs
// (SHA a9c4216): schedule = "schedule", cancel = "cancel", execute = "execute".
// The OZ `contracttrait` macro expands these as the on-chain function names.
// OZ contract.rs:272-315 (SHA a9c4216).
const FN_SCHEDULE: &str = "schedule";
const FN_CANCEL: &str = "cancel";
const FN_EXECUTE: &str = "execute";

// ── Public API ────────────────────────────────────────────────────────────────

/// Schedules an upgrade timelock operation on the OZ timelock contract.
///
/// Wraps `Timelock::schedule(target, function, args, predecessor, salt, delay, proposer)`.
/// The proposer is `signer.account_id()` (the operator G-key); the caller MUST
/// have previously granted `PROPOSER_ROLE` on the timelock contract to that address.
///
/// # Salt derivation
///
/// Salt = `sha256(request_id_bytes || timestamp_nanos_be)`. Non-deterministic per
/// call: two identical `(target, function, args, predecessor, delay)` inputs produce
/// different `operation_id` values when called with different `request_id` values
/// or at different wall-clock times. This prevents operation-ID collisions from
/// replayed schedule requests.
///
/// # Return value
///
/// Returns a [`ScheduledTimelockOperation`] containing the on-chain operation id
/// and the derived salt. The salt is not stored on-chain and cannot be recomputed;
/// the caller MUST record it for subsequent `execute` or `cancel` calls.
///
/// # Event cross-confirmation
///
/// After submission, the presence of an `OperationScheduled` event in the
/// transaction's contract events is verified on both primary and secondary RPCs concurrently
/// via `cross_confirm_event`.
///
/// # Mainnet refusal
///
/// A mainnet `network_passphrase` or a mainnet-pattern `primary_rpc_url` is
/// refused with [`SaError::MainnetWriteForbidden`] before any signing call and
/// any request.
///
/// # Errors
///
/// A [`TimelockScheduleError`] with the [`SaError`] and, after a signed
/// request, the operation and its salt. That includes a failed simulation of
/// the signed transaction and a submission whose outcome is unknown.
///
/// After a signed request, match these errors through [`SaError::inner`].
///
/// - [`SaError::MainnetWriteForbidden`]: the mainnet refusal above, or a
///   submit-layer refusal of an endpoint that reports mainnet.
/// - [`SaError::TimelockScheduleFailed`]: authorisation, delay, or submission
///   failure, an unknown outcome included; typed `failure_reason` from the OZ
///   error code.
/// - [`SaError::NetworkRpcDivergence`]: the RPCs return different operation
///   IDs, or only one of them confirms the event within 20 seconds.
pub async fn schedule_upgrade(
    args: TimelockScheduleArgs<'_>,
) -> Result<ScheduledTimelockOperation, TimelockScheduleError> {
    refuse_mainnet_sa(args.network_passphrase, args.primary_rpc_url)?;

    let TimelockScheduleArgs {
        submission_recorder,
        timelock_contract_strkey,
        target_strkey,
        function,
        args,
        predecessor,
        delay_ledgers,
        signer,
        primary_rpc_url,
        secondary_rpc_url,
        network_passphrase,
        audit_writer,
        request_id,
    } = args;

    let timestamp_nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0u128);

    let salt_bytes = derive_schedule_salt_impl(request_id, timestamp_nanos);

    // Build the `schedule` InvokeHostFunction call.
    // OZ TimelockController::schedule signature (contract.rs:272-285, SHA a9c4216):
    //   fn schedule(e, target: Address, function: Symbol, args: Vec<Val>,
    //               predecessor: BytesN<32>, salt: BytesN<32>, delay: u32, proposer: Address)
    //   -> BytesN<32>
    let operation = encode_operation(
        timelock_contract_strkey,
        target_strkey,
        function,
        &args,
        &predecessor,
        &salt_bytes,
    )
    .map_err(|reason| TimelockVerb::Schedule.simulation_failed(reason, request_id))?;

    let proposer = signer
        .public_key()
        .await
        .map_err(|e| SaError::TimelockScheduleFailed {
            failure_reason: TimelockScheduleFailureReason::SimulationFailed,
            redacted_reason: format!("proposer public key fetch failed: {e}"),
            request_id: request_id.to_owned(),
        })?;
    let proposer_strkey = proposer.to_string();
    let proposer_sc_address = ScAddress::Account(AccountId(
        stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256(proposer.0)),
    ));

    // Invoke arguments for the timelock `schedule` call: the operation's five,
    // then `delay` and `proposer`.
    let invoke_args: Vec<ScVal> = operation
        .arguments
        .iter()
        .cloned()
        .chain([
            ScVal::U32(delay_ledgers),
            ScVal::Address(proposer_sc_address),
        ])
        .collect();

    let invoke_args_vecm: VecM<ScVal> =
        invoke_args
            .try_into()
            .map_err(|e| SaError::TimelockScheduleFailed {
                failure_reason: TimelockScheduleFailureReason::SimulationFailed,
                redacted_reason: format!("schedule args VecM encoding failed: {e:?}"),
                request_id: request_id.to_owned(),
            })?;

    let schedule_fn_sym =
        ScSymbol::try_from(FN_SCHEDULE).map_err(|e| SaError::TimelockScheduleFailed {
            failure_reason: TimelockScheduleFailureReason::SimulationFailed,
            redacted_reason: format!("'schedule' symbol encoding failed: {e:?}"),
            request_id: request_id.to_owned(),
        })?;

    let invocation = InvokeContractArgs {
        contract_address: operation.timelock.clone(),
        function_name: schedule_fn_sym,
        args: invoke_args_vecm,
    };

    // The OZ TimelockController is NOT a smart-account; `schedule` calls
    // `proposer.require_auth()` on the G-key Address argument, and the
    // controller exposes no `__check_auth`, so the call is submitted through
    // the direct G-key auth path rather than `submit_signed_invoke`.
    // OZ mod.rs:180-181 (SHA a9c4216): `proposer.require_auth()`.
    let operation_id = simulate_hash_operation(
        timelock_contract_strkey,
        &operation,
        primary_rpc_url,
        secondary_rpc_url,
        network_passphrase,
        request_id,
        TimelockVerb::Schedule,
    )
    .await?;
    let scheduled = ScheduledTimelockOperation {
        operation_id: operation_id.clone(),
        salt: salt_bytes,
    };
    let failure = |error: SaError| TimelockScheduleError {
        operation: error.signed_request().map(|_| scheduled.clone()),
        error,
    };
    let result = crate::timelock_submit::submit_timelock_invoke_described(
        crate::timelock_submit::TimelockSubmitArgs {
            schedule_identity: Some((timelock_contract_strkey, operation_id.inner)),
            invocation,
            signer,
            primary_rpc_url,
            secondary_rpc_url,
            network_passphrase,
            timeout: TIMELOCK_SUBMIT_TIMEOUT,
            op_label: "timelock_schedule",
            admission: stellar_agent_network::SigningAdmission::Recorded(submission_recorder),
        },
    )
    .await
    .map_err(|e| failure(schedule_submit_error(e, request_id)))?;

    if !matches!(&result.return_val, ScVal::Bytes(bytes) if bytes.as_slice() == operation_id.inner)
    {
        return Err(failure(result.confirmed_error(
            SaError::IntentBindingMismatch { field: "purpose" },
        )));
    }

    // Cross-confirm OperationScheduled event on BOTH primary and secondary RPCs.
    cross_confirm_event(
        TimelockEvent::Scheduled,
        &result.tx_hash,
        &operation_id,
        timelock_contract_strkey,
        [primary_rpc_url, secondary_rpc_url],
        tokio::time::Instant::now() + CATCH_UP_TIMEOUT,
        request_id,
    )
    .await
    .map_err(|e| match e {
        CrossConfirmError::EventMissing(reason) => SaError::TimelockScheduleFailed {
            failure_reason: TimelockScheduleFailureReason::EventConfirmationMissing,
            redacted_reason: reason,
            request_id: request_id.to_owned(),
        },
        CrossConfirmError::Divergence {
            sa_err,
            primary_present,
            secondary_present,
        } => {
            // Emit the divergence audit row before propagating.
            // The on-chain op may have landed; this forensic row records the
            // divergent RPC views so the operator can reconcile ledger state.
            emit_timelock_divergence_audit(
                audit_writer,
                timelock_contract_strkey,
                &operation_id,
                &result.tx_hash,
                "schedule",
                primary_present,
                secondary_present,
                request_id,
            );
            sa_err
        }
    })
    .and_then(|()| {
        info!(
            operation_id = %operation_id.redacted(),
            timelock = %redact_strkey_first5_last5(timelock_contract_strkey),
            tx_hash = %&result.tx_hash[..result.tx_hash.len().min(TX_HASH_LOG_PREFIX_LEN)],
            "timelock: operation scheduled"
        );
        emit_scheduled_audit(
            audit_writer,
            &operation_id,
            timelock_contract_strkey,
            target_strkey,
            function,
            delay_ledgers,
            &proposer_strkey,
            &result.tx_hash,
            request_id,
        )
    })
    .map_err(|error| failure(result.confirmed_error(error)))?;

    Ok(scheduled)
}

/// Cancels a pending timelock operation.
///
/// Wraps `Timelock::cancel(operation_id, canceller)`. The canceller must hold
/// `CANCELLER_ROLE` on the timelock contract. In the default OZ timelock-controller
/// configuration, proposers are automatically granted the canceller role at
/// initialisation time (contract.rs:255-258, SHA `a9c4216`).
///
/// # Event cross-confirmation
///
/// After submission, the presence of an `OperationCancelled` event in the
/// transaction's contract events is verified. If absent, returns
/// [`SaError::TimelockCancelFailed`] with reason `EventConfirmationMissing`.
///
/// # Mainnet refusal
///
/// A mainnet `network_passphrase` or a mainnet-pattern `primary_rpc_url` is
/// refused with [`SaError::MainnetWriteForbidden`] before any signing call and
/// any request.
///
/// # Errors
///
/// After a signed request, match these errors through [`SaError::inner`].
///
/// - [`SaError::TimelockCancelFailed`]: authorisation, invalid state, or
///   submission failure; typed `failure_reason` from the OZ error code.
///   The canonical cancel failure mode is `InvalidOperationState` (OZ code
///   4002), fired by `cancel_operation` (`packages/governance/src/timelock/
///   storage.rs:378`, SHA `a9c4216`) when the operation is not in `Pending`
///   state, including when it was never scheduled. Code 4006
///   (`OperationNotScheduled`) is not reachable from the canonical cancel
///   path.
/// - [`SaError::MainnetWriteForbidden`]: the mainnet refusal above, or a
///   submit-layer refusal of an endpoint that reports mainnet.
pub async fn cancel(args: TimelockCancelArgs<'_>) -> Result<(), SaError> {
    refuse_mainnet_sa(args.network_passphrase, args.primary_rpc_url)?;

    let TimelockCancelArgs {
        intent_admission,
        timelock_contract_strkey,
        operation_id,
        signer,
        primary_rpc_url,
        secondary_rpc_url,
        network_passphrase,
        audit_writer,
        request_id,
    } = args;

    let timelock_sc_address =
        parse_c_strkey_to_smart_account(timelock_contract_strkey).map_err(|e| {
            SaError::TimelockCancelFailed {
                failure_reason: TimelockCancelFailureReason::SimulationFailed,
                redacted_reason: format!("timelock address parse failed: {e:?}"),
                request_id: request_id.to_owned(),
            }
        })?;

    // Build canceller ScVal (G-key Address)
    let canceller = signer
        .public_key()
        .await
        .map_err(|e| SaError::TimelockCancelFailed {
            failure_reason: TimelockCancelFailureReason::SimulationFailed,
            redacted_reason: format!("canceller public key fetch failed: {e}"),
            request_id: request_id.to_owned(),
        })?;
    let canceller_strkey = canceller.to_string();
    let canceller_sc_address = ScAddress::Account(AccountId(
        stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256(canceller.0)),
    ));

    // Build ScVal for operation_id (BytesN<32>)
    let op_id_scbytes =
        stellar_xdr::ScBytes(operation_id.inner.to_vec().try_into().map_err(|e| {
            SaError::TimelockCancelFailed {
                failure_reason: TimelockCancelFailureReason::SimulationFailed,
                redacted_reason: format!("operation_id ScBytes failed: {e:?}"),
                request_id: request_id.to_owned(),
            }
        })?);

    // OZ TimelockController::cancel(e, operation_id: BytesN<32>, canceller: Address)
    // contract.rs:307-309, SHA a9c4216.
    let invoke_args: Vec<ScVal> = vec![
        ScVal::Bytes(op_id_scbytes),
        ScVal::Address(canceller_sc_address),
    ];
    let invoke_args_vecm: VecM<ScVal> =
        invoke_args
            .try_into()
            .map_err(|e| SaError::TimelockCancelFailed {
                failure_reason: TimelockCancelFailureReason::SimulationFailed,
                redacted_reason: format!("cancel args VecM encoding failed: {e:?}"),
                request_id: request_id.to_owned(),
            })?;

    let cancel_fn_sym =
        ScSymbol::try_from(FN_CANCEL).map_err(|e| SaError::TimelockCancelFailed {
            failure_reason: TimelockCancelFailureReason::SimulationFailed,
            redacted_reason: format!("'cancel' symbol encoding failed: {e:?}"),
            request_id: request_id.to_owned(),
        })?;

    let invocation = InvokeContractArgs {
        contract_address: timelock_sc_address,
        function_name: cancel_fn_sym,
        args: invoke_args_vecm,
    };

    // The OZ TimelockController is NOT a smart-account; `cancel` calls
    // `canceller.require_auth()` on the G-key Address argument.
    // OZ mod.rs:292 (SHA a9c4216): `canceller.require_auth()`.
    let result = crate::timelock_submit::submit_timelock_invoke_described(
        crate::timelock_submit::TimelockSubmitArgs {
            schedule_identity: None,
            invocation,
            signer,
            primary_rpc_url,
            secondary_rpc_url,
            network_passphrase,
            timeout: TIMELOCK_SUBMIT_TIMEOUT,
            op_label: "timelock_cancel",
            admission: stellar_agent_network::SigningAdmission::NoValue(intent_admission),
        },
    )
    .await
    .map_err(|e| cancel_submit_error(e, request_id))?;

    // Cross-confirm OperationCancelled event on BOTH primary and secondary RPCs.
    cross_confirm_event(
        TimelockEvent::Cancelled,
        &result.tx_hash,
        operation_id,
        timelock_contract_strkey,
        [primary_rpc_url, secondary_rpc_url],
        tokio::time::Instant::now() + CATCH_UP_TIMEOUT,
        request_id,
    )
    .await
    .map_err(|e| match e {
        CrossConfirmError::EventMissing(reason) => SaError::TimelockCancelFailed {
            failure_reason: TimelockCancelFailureReason::EventConfirmationMissing,
            redacted_reason: reason,
            request_id: request_id.to_owned(),
        },
        CrossConfirmError::Divergence {
            sa_err,
            primary_present,
            secondary_present,
        } => {
            // Emit the divergence audit row before propagating.
            emit_timelock_divergence_audit(
                audit_writer,
                timelock_contract_strkey,
                operation_id,
                &result.tx_hash,
                "cancel",
                primary_present,
                secondary_present,
                request_id,
            );
            sa_err
        }
    })
    .and_then(|()| {
        info!(
            operation_id = %operation_id.redacted(),
            timelock = %redact_strkey_first5_last5(timelock_contract_strkey),
            tx_hash = %&result.tx_hash[..result.tx_hash.len().min(TX_HASH_LOG_PREFIX_LEN)],
            "timelock: operation cancelled"
        );
        emit_cancelled_audit(
            audit_writer,
            operation_id,
            timelock_contract_strkey,
            &canceller_strkey,
            &result.tx_hash,
            request_id,
        )
    })
    .map_err(|error| result.confirmed_error(error))
}

/// Executes a ready timelock operation.
///
/// Pre-checks the operation state cross-RPC BEFORE simulating the hash or
/// submitting the transaction. If the state is not `Ready`, returns
/// [`SaError::TimelockExecuteFailed`] with reason `OperationNotReady`, fail-CLOSED
/// without wasting a `simulate_hash_operation` round-trip.
///
/// When `expected_operation_id` is `Some`, the pre-check runs against the
/// caller-supplied id immediately. After `simulate_hash_operation` confirms the
/// authoritative id, the two are validated; a mismatch returns
/// [`SaError::TimelockExecuteFailed`] with reason `OperationIdMismatch`.
///
/// # Mainnet refusal
///
/// A mainnet `network_passphrase` or a mainnet-pattern `primary_rpc_url` is
/// refused with [`SaError::MainnetWriteForbidden`] before any signing call and
/// any request. The refusal also precedes the RPC client construction of the
/// pre-check.
///
/// # Pre-check ordering
///
/// 1. Build RPC clients.
/// 2. If `expected_operation_id` is `Some`, query state cross-RPC using it first.
///    If state is not `Ready`, return early (skip hash simulate; avoids wasted work).
/// 3. Call `simulate_hash_operation` to derive the authoritative `operation_id`.
/// 4. If `expected_operation_id` was `Some`, validate against derived id.
/// 5. If `expected_operation_id` was `None`, query state now using the derived id.
/// 6. Proceed with submission.
///
/// # Event cross-confirmation
///
/// After submission, the presence of an `OperationExecuted` event in the
/// transaction's contract events is verified. If absent, returns
/// [`SaError::TimelockExecuteFailed`] with reason `EventConfirmationMissing`.
///
/// # Errors
///
/// After a signed request, match these errors through [`SaError::inner`].
///
/// - [`SaError::TimelockExecuteFailed`]: pre-check failure, invalid state,
///   operation-id mismatch, or submission failure.
/// - [`SaError::NetworkRpcDivergence`]: primary and secondary RPCs still
///   disagree on the operation state after 20 seconds of pre-check, return
///   different operation IDs, or only one of them confirms the event within 20
///   seconds.
/// - [`SaError::MainnetWriteForbidden`]: the mainnet refusal above, or a
///   submit-layer refusal of an endpoint that reports mainnet.
pub async fn execute(args: TimelockExecuteArgs<'_>) -> Result<String, SaError> {
    refuse_mainnet_sa(args.network_passphrase, args.primary_rpc_url)?;
    // `execute` reads the operation from both endpoints before it reaches the
    // submit, so an endpoint that cannot be a witness refuses before those reads.
    checked_secondary_rpc_url(
        args.primary_rpc_url,
        Some(args.secondary_rpc_url),
        args.network_passphrase,
    )?;

    let TimelockExecuteArgs {
        timelock_contract_strkey,
        target_strkey,
        function,
        args,
        predecessor,
        salt,
        signer,
        primary_rpc_url,
        secondary_rpc_url,
        network_passphrase,
        audit_writer,
        request_id,
        expected_operation_id,
        submission_recorder,
    } = args;

    // Pre-check operation state cross-RPC before submitting.
    // Fail-CLOSED if not Ready to avoid a wasted on-chain panic round-trip.
    let primary_rpc =
        StellarRpcClient::new(primary_rpc_url).map_err(|e| SaError::TimelockExecuteFailed {
            failure_reason: TimelockExecuteFailureReason::SimulationFailed,
            redacted_reason: format!("primary RPC client construction failed: {e}"),
            request_id: request_id.to_owned(),
        })?;
    let secondary_rpc =
        StellarRpcClient::new(secondary_rpc_url).map_err(|e| SaError::TimelockExecuteFailed {
            failure_reason: TimelockExecuteFailureReason::SimulationFailed,
            redacted_reason: format!("secondary RPC client construction failed: {e}"),
            request_id: request_id.to_owned(),
        })?;

    // If the caller supplies the operation_id (CLI path), run the cross-RPC state
    // pre-check immediately using that id. If the state is not Ready, return early
    // and skip the `simulate_hash_operation` network round-trip entirely.
    //
    // This preserves the fail-CLOSED pre-check while eliminating a
    // wasted simulate for Done / Unset / Waiting operations.
    if let Some(pre_check_id) = expected_operation_id {
        require_operation_ready(
            &primary_rpc,
            &secondary_rpc,
            timelock_contract_strkey,
            pre_check_id,
            network_passphrase,
            request_id,
        )
        .await?;
    }

    // Derive operation_id by simulating `hash_operation(target, function, args,
    // predecessor, salt)` on the OZ Timelock contract (mod.rs:98-108, SHA a9c4216).
    // Both primary and secondary RPCs simulate; hashes must match (divergence is
    // a security failure).
    let operation = encode_operation(
        timelock_contract_strkey,
        target_strkey,
        function,
        &args,
        &predecessor,
        &salt,
    )
    .map_err(|reason| TimelockVerb::Execute.simulation_failed(reason, request_id))?;
    let operation_id = simulate_hash_operation(
        timelock_contract_strkey,
        &operation,
        primary_rpc_url,
        secondary_rpc_url,
        network_passphrase,
        request_id,
        TimelockVerb::Execute,
    )
    .await?;

    // If the caller supplied `expected_operation_id`, the simulate-derived id is
    // the authoritative value. A mismatch means the caller's args or id are wrong;
    // return a typed `OperationIdMismatch` so the operator can triage without
    // inspecting RPC responses.
    if let Some(expected) = expected_operation_id
        && *expected != operation_id
    {
        return Err(SaError::TimelockExecuteFailed {
            failure_reason: TimelockExecuteFailureReason::OperationIdMismatch,
            redacted_reason: "operation_id must match the operation derived from the scheduled \
                              target, function, arguments, salt and predecessor; check \
                              --operation-id, --target, --function, --salt and predecessor \
                              against the scheduled operation."
                .to_owned(),
            request_id: request_id.to_owned(),
        });
    }

    // ── State check when no expected_operation_id was supplied ────────────────
    //
    // When the caller did not provide an expected_operation_id (e.g. integration
    // tests), the state pre-check runs now using the simulate-derived id.
    // This is the fallback path; the CLI path always provides an id.
    if expected_operation_id.is_none() {
        require_operation_ready(
            &primary_rpc,
            &secondary_rpc,
            timelock_contract_strkey,
            &operation_id,
            network_passphrase,
            request_id,
        )
        .await?;
    }

    // Build the `execute` call.
    // OZ TimelockController::execute signature (contract.rs:286-304, SHA a9c4216):
    //   fn execute(e, target: Address, function: Symbol, args: Vec<Val>,
    //              predecessor: BytesN<32>, salt: BytesN<32>, executor: Option<Address>)
    //   -> Val
    //
    // executor: Option<Address>; open execution passes ScVal::Void (Soroban
    // `None`). The OZ timelock-controller allows open execution when no
    // executors are configured (contract.rs:295-296, SHA a9c4216), and the
    // wallet always executes openly.
    let invoke_args: Vec<ScVal> = operation
        .arguments
        .iter()
        .cloned()
        .chain([ScVal::Void])
        .collect();
    let invoke_args_vecm: VecM<ScVal> =
        invoke_args
            .try_into()
            .map_err(|e| SaError::TimelockExecuteFailed {
                failure_reason: TimelockExecuteFailureReason::SimulationFailed,
                redacted_reason: format!("execute args VecM encoding failed: {e:?}"),
                request_id: request_id.to_owned(),
            })?;

    let execute_fn_sym =
        ScSymbol::try_from(FN_EXECUTE).map_err(|e| SaError::TimelockExecuteFailed {
            failure_reason: TimelockExecuteFailureReason::SimulationFailed,
            redacted_reason: format!("'execute' symbol encoding failed: {e:?}"),
            request_id: request_id.to_owned(),
        })?;

    let invocation = InvokeContractArgs {
        contract_address: operation.timelock,
        function_name: execute_fn_sym,
        args: invoke_args_vecm,
    };

    // The OZ TimelockController is NOT a smart-account; `execute` calls
    // `executor.require_auth()` on the G-key Address argument (only when an
    // explicit executor is supplied; open execution passes None).
    // OZ mod.rs:244-245 (SHA a9c4216): `if let Some(ref exec) = executor { exec.require_auth() }`.
    let result = crate::timelock_submit::submit_timelock_invoke_described(
        crate::timelock_submit::TimelockSubmitArgs {
            schedule_identity: None,
            invocation,
            signer,
            primary_rpc_url,
            secondary_rpc_url,
            network_passphrase,
            timeout: TIMELOCK_SUBMIT_TIMEOUT,
            op_label: "timelock_execute",
            admission: stellar_agent_network::SigningAdmission::Recorded(submission_recorder),
        },
    )
    .await
    .map_err(|e| execute_submit_error(e, request_id))?;

    // Cross-confirm OperationExecuted event on BOTH primary and secondary RPCs.
    cross_confirm_event(
        TimelockEvent::Executed,
        &result.tx_hash,
        &operation_id,
        timelock_contract_strkey,
        [primary_rpc_url, secondary_rpc_url],
        tokio::time::Instant::now() + CATCH_UP_TIMEOUT,
        request_id,
    )
    .await
    .map_err(|e| match e {
        CrossConfirmError::EventMissing(reason) => SaError::TimelockExecuteFailed {
            failure_reason: TimelockExecuteFailureReason::EventConfirmationMissing,
            redacted_reason: reason,
            request_id: request_id.to_owned(),
        },
        CrossConfirmError::Divergence {
            sa_err,
            primary_present,
            secondary_present,
        } => {
            // Emit the divergence audit row before propagating.
            emit_timelock_divergence_audit(
                audit_writer,
                timelock_contract_strkey,
                &operation_id,
                &result.tx_hash,
                "execute",
                primary_present,
                secondary_present,
                request_id,
            );
            sa_err
        }
    })
    .and_then(|()| {
        info!(
            operation_id = %operation_id.redacted(),
            timelock = %redact_strkey_first5_last5(timelock_contract_strkey),
            tx_hash = %&result.tx_hash[..result.tx_hash.len().min(TX_HASH_LOG_PREFIX_LEN)],
            "timelock: operation executed"
        );
        emit_executed_audit(
            audit_writer,
            &operation_id,
            timelock_contract_strkey,
            &result.tx_hash,
            request_id,
        )
    })
    .map_err(|error| result.confirmed_error(error))?;

    Ok(result.tx_hash)
}

/// Returns all pending (Waiting or Ready) timelock operations for a given
/// timelock contract, derived from the wallet's audit log.
///
/// Scans the audit log for `SaTimelockScheduled` rows that are not matched
/// by a `SaTimelockCancelled` or `SaTimelockExecuted` row. For each candidate
/// operation_id, queries `get_operation_ledger` cross-RPC and filters to
/// `Waiting` or `Ready` states.
///
/// # Errors
///
/// - [`SaError::NetworkRpcDivergence`]: primary and secondary RPCs still
///   disagree on `get_operation_ledger` for a candidate operation after 20
///   seconds.
/// - [`SaError::AuditLog`]: audit-log integrity error.
pub async fn list_pending(
    timelock_contract_strkey: &str,
    audit_writer: &Arc<Mutex<AuditWriter>>,
    primary_rpc_url: &str,
    secondary_rpc_url: &str,
    network_passphrase: &str,
    request_id: &str,
) -> Result<Vec<PendingTimelockOperation>, SaError> {
    use stellar_agent_core::audit_log::reader::AuditReader;

    // Acquire reader from the audit writer Arc.
    let reader = AuditReader::new(Arc::clone(audit_writer), None);

    // Audit rows store strkeys in first-5-last-5 redacted form. The reader's
    // `find_pending_timelock_operations` matches on the redacted form, NOT the
    // full C-strkey. Passing the full strkey would silently return Ok(vec![])
    // for every call. Redact at the call site to match the reader contract.
    let timelock_contract_redacted = redact_strkey_first5_last5(timelock_contract_strkey);
    let candidates = reader
        .find_pending_timelock_operations(&timelock_contract_redacted)
        .map_err(SaError::AuditLog)?;

    // Use TimelockListPendingFailed for read-path failures; omit the full URL
    // from the error message to avoid leaking internal infrastructure hostnames.
    let primary_rpc = StellarRpcClient::new(primary_rpc_url).map_err(|_e| {
        SaError::TimelockListPendingFailed {
            redacted_reason: "primary RPC client construction failed: invalid URL".to_owned(),
        }
    })?;
    let secondary_rpc = StellarRpcClient::new(secondary_rpc_url).map_err(|_e| {
        SaError::TimelockListPendingFailed {
            redacted_reason: "secondary RPC client construction failed: invalid URL".to_owned(),
        }
    })?;

    // Fetch the current ledger from the primary RPC for state enrichment.
    // Fail-CLOSED: if the RPC is unreachable we cannot determine Waiting vs
    // Ready for any pending operation. The error keeps a Ready operation from
    // being surfaced as Waiting, since stale state could delay a time-sensitive
    // execution.
    let current_ledger = fetch_latest_ledger(&primary_rpc).await.ok_or_else(|| {
        SaError::TimelockListPendingFailed {
            redacted_reason: "fetch_latest_ledger returned None for primary RPC; \
                     cannot enrich operation states for list_pending — \
                     check RPC reachability"
                .to_owned(),
        }
    })?;

    let timelock_sc_address =
        parse_c_strkey_to_smart_account(timelock_contract_strkey).map_err(|e| {
            SaError::DeploymentFailed {
                phase: "simulate",
                redacted_reason: format!("timelock address parse for list_pending: {e:?}"),
            }
        })?;

    let mut results = Vec::with_capacity(candidates.len());
    // `candidates` grows with the wallet's own scheduling history (one row per
    // `schedule` call, uncapped); the audit log has no expiry or count limit.
    // Each candidate costs a cross-RPC round-trip (primary + secondary), each
    // read bounded by `TIMELOCK_READ_TIMEOUT`. `LIST_PENDING_TOTAL_BUDGET`
    // bounds the whole scan once, across every candidate.
    let list_pending_budget = SequentialRpcBudget::new(LIST_PENDING_TOTAL_BUDGET);

    for (op_id_hex, scheduled_request_id, _timelock_redacted) in candidates {
        // Decode full hex operation_id.
        let op_bytes = stellar_agent_core::hex::decode_hex32(&op_id_hex).map_err(|_| {
            SaError::DeploymentFailed {
                phase: "simulate",
                redacted_reason: format!("invalid operation_id hex in audit log: {op_id_hex}"),
            }
        })?;
        let operation_id = TimelockOperationId::from_bytes(op_bytes);

        let state = bound_stage(
            list_pending_budget,
            "query_operation_state_cross_rpc",
            query_operation_state_cross_rpc(
                &primary_rpc,
                &secondary_rpc,
                timelock_contract_strkey,
                &operation_id,
                network_passphrase,
                tokio::time::Instant::now() + CATCH_UP_TIMEOUT,
                request_id,
            ),
        )
        .await
        .map_err(|elapsed| SaError::TimelockListPendingFailed {
            redacted_reason: format!(
                "collective list_pending budget of {}s elapsed during {}; the RPC \
                 endpoint may be slow or unreachable",
                elapsed.total_secs, elapsed.stage
            ),
        })??;

        let enriched_state = enrich_state_view_with_current_ledger(state, current_ledger);

        // Filter: only Waiting and Ready operations.
        match &enriched_state {
            TimelockOperationStateView::Waiting { .. }
            | TimelockOperationStateView::Ready { .. } => {
                results.push(PendingTimelockOperation {
                    operation_id,
                    state: enriched_state,
                    timelock_contract: timelock_sc_address.clone(),
                    scheduled_at_request_id: scheduled_request_id,
                });
            }
            TimelockOperationStateView::Unset | TimelockOperationStateView::Done => {
                // Skip: operation is no longer pending on-chain.
            }
        }
    }

    Ok(results)
}

/// Fetches the latest ledger sequence from an RPC endpoint.
async fn fetch_latest_ledger(rpc: &StellarRpcClient) -> Option<u32> {
    let server = Client::new(rpc.url()).ok()?;
    let info = server.get_latest_ledger().await.ok()?;
    Some(info.sequence)
}

/// Refuses to execute `operation_id` unless both endpoints agree that it is
/// `Ready` at the primary's latest ledger.
///
/// # Errors
///
/// - The refusals of [`query_operation_state_cross_rpc`].
/// - [`SaError::TimelockExecuteFailed`] with reason `SimulationFailed` when the
///   latest ledger cannot be fetched, `OperationNotReady` for a `Waiting` or
///   `Unset` operation, and `InvalidOperationState` for a `Done` one.
async fn require_operation_ready(
    primary_rpc: &StellarRpcClient,
    secondary_rpc: &StellarRpcClient,
    timelock_contract_strkey: &str,
    operation_id: &TimelockOperationId,
    network_passphrase: &str,
    request_id: &str,
) -> Result<(), SaError> {
    let state = query_operation_state_cross_rpc(
        primary_rpc,
        secondary_rpc,
        timelock_contract_strkey,
        operation_id,
        network_passphrase,
        tokio::time::Instant::now() + CATCH_UP_TIMEOUT,
        request_id,
    )
    .await?;

    // query_operation_state_cross_rpc returns current_ledger as a 0
    // placeholder; enrich with the primary's latest ledger, read by
    // `fetch_latest_ledger`, so a Ready operation is not misclassified as
    // Waiting. Fail closed if the ledger cannot be fetched.
    let current_ledger =
        fetch_latest_ledger(primary_rpc)
            .await
            .ok_or_else(|| SaError::TimelockExecuteFailed {
                failure_reason: TimelockExecuteFailureReason::SimulationFailed,
                redacted_reason: "fetch_latest_ledger returned None for primary RPC; \
                              cannot determine operation readiness"
                    .to_owned(),
                request_id: request_id.to_owned(),
            })?;

    match enrich_state_view_with_current_ledger(state, current_ledger) {
        TimelockOperationStateView::Ready { .. } => Ok(()),
        TimelockOperationStateView::Waiting {
            ready_ledger,
            current_ledger,
        } => Err(SaError::TimelockExecuteFailed {
            failure_reason: TimelockExecuteFailureReason::OperationNotReady {
                observed_state: "Waiting".to_owned(),
                current_ledger: Some(current_ledger),
                ready_ledger,
            },
            redacted_reason: format!(
                "operation is Waiting; ready at ledger {ready_ledger}, \
                 current {current_ledger}"
            ),
            request_id: request_id.to_owned(),
        }),
        TimelockOperationStateView::Unset => Err(SaError::TimelockExecuteFailed {
            failure_reason: TimelockExecuteFailureReason::OperationNotReady {
                observed_state: "Unset".to_owned(),
                // No current-ledger value is meaningful for an Unset
                // operation (never scheduled / already cancelled).
                current_ledger: None,
                ready_ledger: 0,
            },
            redacted_reason: "operation is Unset (not scheduled or already cancelled)".to_owned(),
            request_id: request_id.to_owned(),
        }),
        TimelockOperationStateView::Done => Err(SaError::TimelockExecuteFailed {
            failure_reason: TimelockExecuteFailureReason::InvalidOperationState,
            redacted_reason: "operation is already Done (already executed)".to_owned(),
            request_id: request_id.to_owned(),
        }),
    }
}

/// Checks endpoint identity and reads one bounded operation hash.
///
/// An unavailable endpoint, simulation or deadline refuses with
/// [`SaError::LedgerWitnessUnavailable`] when `witness_refusal` is set, and
/// with the simulation failure of `verb` otherwise.
async fn checked_hash_simulation(
    client: &StellarRpcClient,
    envelope: &stellar_xdr::TransactionEnvelope,
    passphrase: &str,
    deadline: tokio::time::Instant,
    request_id: &str,
    verb: TimelockVerb,
    witness_refusal: bool,
) -> Result<stellar_rpc_client::SimulateTransactionResponse, SaError> {
    let unavailable = |reason: &'static str| {
        if witness_refusal {
            SaError::LedgerWitnessUnavailable { reason }
        } else {
            verb.simulation_failed(reason.into(), request_id)
        }
    };
    tokio::time::timeout_at(deadline, async {
        client
            .endpoint_identity(passphrase, deadline)
            .await
            .map_err(|error| match error {
                stellar_agent_core::WalletError::Network(
                    stellar_agent_core::NetworkError::MainnetWriteForbidden,
                ) => SaError::MainnetWriteForbidden,
                stellar_agent_core::WalletError::Network(
                    stellar_agent_core::NetworkError::EndpointNetworkMismatch { .. },
                ) => SaError::LedgerWitnessUnavailable {
                    reason: "operation hash endpoint serves another network",
                },
                stellar_agent_core::WalletError::Network(
                    stellar_agent_core::NetworkError::UnsupportedProtocolVersion { .. },
                ) => SaError::LedgerWitnessUnavailable {
                    reason: "operation hash endpoint uses an unsupported protocol",
                },
                _ => unavailable("operation hash endpoint identity is unavailable"),
            })?;
        client
            .simulate_transaction_envelope(envelope)
            .await
            .map_err(|_| unavailable("operation hash simulation is unavailable"))
    })
    .await
    .map_err(|_| unavailable("operation hash simulation deadline elapses"))?
}

/// Derives the OZ timelock operation ID by simulating `hash_operation` on-chain
/// against BOTH primary and secondary RPCs concurrently.
///
/// Calls `Timelock::hash_operation(e, target, function, args, predecessor, salt) -> BytesN<32>`
/// (`packages/governance/src/timelock/mod.rs:98-108`, SHA `a9c4216`); the
/// on-chain result is authoritative.
///
/// Both RPCs MUST return the identical 32-byte hash. A mismatch yields
/// [`SaError::NetworkRpcDivergence`]. This prevents a compromised primary RPC
/// from returning a fake hash that would only be caught after fees are wasted.
///
/// Uses the same fee-less simulate-transaction pattern as [`query_operation_ready_ledger`].
///
/// There is no canonical dual-RPC `simulateTransaction` for `hash_operation`;
/// this is wallet-specific defence-in-depth.
///
/// # Errors
///
/// - The simulation failure of `verb` ([`SaError::TimelockScheduleFailed`] or
///   [`SaError::TimelockExecuteFailed`], reason `SimulationFailed`): RPC,
///   encoding, or unexpected return type from either RPC, and every primary
///   transport failure.
/// - [`SaError::NetworkRpcDivergence`]: primary and secondary RPCs returned different
///   `hash_operation` results. Wire code `network.rpc_divergence`; forensic spine uses
///   the first 8 bytes (16 hex chars) of SHA-256 of each returned hash.
/// - [`SaError::MainnetWriteForbidden`]: an endpoint reports the mainnet
///   passphrase.
/// - [`SaError::LedgerWitnessUnavailable`]: an endpoint serves another network
///   or an unsupported protocol, the secondary client cannot be built, or, for
///   the schedule verb, any secondary transport failure.
async fn simulate_hash_operation(
    timelock_contract_strkey: &str,
    operation: &TimelockOperation,
    primary_rpc_url: &str,
    secondary_rpc_url: &str,
    network_passphrase: &str,
    request_id: &str,
    verb: TimelockVerb,
) -> Result<TimelockOperationId, SaError> {
    let failed = |reason: String| verb.simulation_failed(reason, request_id);

    // OZ hash_operation(e, target: Address, function: Symbol, args: Vec<Val>,
    //                   predecessor: BytesN<32>, salt: BytesN<32>) -> BytesN<32>
    // mod.rs:98-108 (SHA a9c4216). Argument order mirrors the trait signature exactly.
    let invoke_args_vecm: VecM<ScVal> = operation
        .arguments
        .to_vec()
        .try_into()
        .map_err(|e| failed(format!("invoke args VecM encoding failed: {e:?}")))?;

    let fn_name = ScSymbol::try_from("hash_operation")
        .map_err(|e| failed(format!("'hash_operation' symbol encoding failed: {e:?}")))?;

    let host_fn = HostFunction::InvokeContract(InvokeContractArgs {
        contract_address: operation.timelock.clone(),
        function_name: fn_name,
        args: invoke_args_vecm,
    });

    let op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: host_fn,
            auth: VecM::default(),
        }),
    };

    // Fee-less simulation: the view function `hash_operation` requires no auth.
    // BaselibAccount::new requires a G-strkey, NOT a C-strkey; use the zero-pubkey
    // G-strkey constant (structurally valid; accepted by Soroban RPC for fee-less
    // view-function simulate when resource_fee=0).
    let dummy_source_g_strkey = stellar_strkey::ed25519::PublicKey([0u8; 32]).to_string();
    let mut source_account = BaselibAccount::new(&dummy_source_g_strkey, "0")
        .map_err(|e| failed(format!("BaselibAccount: {e:?}")))?;

    let mut tx_builder = TransactionBuilder::new(&mut source_account, network_passphrase, None);
    tx_builder.fee(BASE_FEE_STROOPS);
    tx_builder.add_operation(op);
    let tx_for_sim = tx_builder.build_for_simulation();

    let primary_server = StellarRpcClient::new(primary_rpc_url)
        .map_err(|_| failed("the primary operation hash client is unavailable".to_owned()))?;
    let secondary_server = StellarRpcClient::new(secondary_rpc_url).map_err(|_| {
        SaError::LedgerWitnessUnavailable {
            reason: "the secondary operation hash client is unavailable",
        }
    })?;
    let deadline = tokio::time::Instant::now() + TIMELOCK_READ_TIMEOUT;
    // Primary transport failures use the verb's simulation error.
    // The secondary schedule probe keeps the witness refusal.
    let sim_envelope = tx_for_sim
        .to_envelope()
        .map_err(|e| failed(format!("to_envelope failed: {e:?}")))?;
    let (primary_sim, secondary_sim) = tokio::join!(
        checked_hash_simulation(
            &primary_server,
            &sim_envelope,
            network_passphrase,
            deadline,
            request_id,
            verb,
            false
        ),
        checked_hash_simulation(
            &secondary_server,
            &sim_envelope,
            network_passphrase,
            deadline,
            request_id,
            verb,
            matches!(verb, TimelockVerb::Schedule)
        ),
    );

    let primary_sim = primary_sim?;
    let secondary_sim = secondary_sim?;

    if let Some(err) = &primary_sim.error {
        return Err(failed(format!(
            "primary simulation error: {}",
            refusal_text(err, &primary_sim.events, &sim_envelope)
        )));
    }
    if let Some(err) = &secondary_sim.error {
        return Err(failed(format!(
            "secondary simulation error: {}",
            refusal_text(err, &secondary_sim.events, &sim_envelope)
        )));
    }

    // Extract the 32-byte hash from both responses.
    let extract_hash = |sim: &stellar_rpc_client::SimulateTransactionResponse,
                        label: &str|
     -> Result<[u8; 32], SaError> {
        let return_val = decode_simulation_results(sim)
            .map_err(|e| failed(format!("{label} simulate results decode failed: {e}")))?
            .into_iter()
            .next()
            .ok_or_else(|| failed(format!("{label} simulate returned no result")))?
            .xdr;
        // hash_operation returns BytesN<32> which the Soroban runtime encodes as ScVal::Bytes.
        match return_val {
            ScVal::Bytes(b) => {
                let slice = b.0.as_slice();
                if slice.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(slice);
                    Ok(arr)
                } else {
                    Err(failed(format!(
                        "{label} hash_operation returned {} bytes, expected 32",
                        slice.len()
                    )))
                }
            }
            other => Err(failed(unexpected_return_reason(
                &format!("{label} hash_operation"),
                "32-byte Bytes",
                &other,
            ))),
        }
    };

    let primary_hash = extract_hash(&primary_sim, "primary")?;
    let secondary_hash = extract_hash(&secondary_sim, "secondary")?;

    // Dual-RPC divergence check: both RPCs MUST agree on the hash value. Each
    // side's digest is the SHA-256 of its returned hash.
    if primary_hash != secondary_hash {
        return Err(timelock_rpc_divergence(
            &Sha256::digest(primary_hash),
            &Sha256::digest(secondary_hash),
            timelock_contract_strkey,
            request_id,
        ));
    }

    Ok(TimelockOperationId::from_bytes(primary_hash))
}

// ── Test helpers ──────────────────────────────────────────────────────────────
//
// These items are only compiled when `feature = "test-helpers"` is active
// or during internal tests.  They expose internal functions for integration-
// test assertions without leaking them into the production public API.

/// URL-based wrapper around `query_operation_state_cross_rpc` for integration tests.
///
/// Constructs [`StellarRpcClient`] instances from URL strings, then delegates
/// to the internal `query_operation_state_cross_rpc` for the cross-RPC state
/// check.  Exposed under `feature = "test-helpers"` so acceptance tests can
/// directly assert the on-chain state after a cancel without going through
/// `list_pending`.
///
/// # Errors
///
/// Returns [`SaError::DeploymentFailed`] on RPC client construction failure.
/// Propagates [`SaError::NetworkRpcDivergence`] from the inner call.
///
#[cfg(any(test, feature = "test-helpers"))]
pub async fn query_operation_state(
    timelock_contract_strkey: &str,
    operation_id: &TimelockOperationId,
    primary_rpc_url: &str,
    secondary_rpc_url: &str,
    network_passphrase: &str,
    request_id: &str,
) -> Result<TimelockOperationStateView, SaError> {
    let primary =
        StellarRpcClient::new(primary_rpc_url).map_err(|e| SaError::DeploymentFailed {
            phase: "simulate",
            redacted_reason: format!("primary RPC client construction failed: {e}"),
        })?;
    let secondary =
        StellarRpcClient::new(secondary_rpc_url).map_err(|e| SaError::DeploymentFailed {
            phase: "simulate",
            redacted_reason: format!("secondary RPC client construction failed: {e}"),
        })?;
    query_operation_state_cross_rpc(
        &primary,
        &secondary,
        timelock_contract_strkey,
        operation_id,
        network_passphrase,
        tokio::time::Instant::now() + CATCH_UP_TIMEOUT,
        request_id,
    )
    .await
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]
    #![allow(
        clippy::expect_used,
        reason = "test-only: expects are correct failure mode"
    )]
    #![allow(clippy::panic, reason = "test-only: panics are correct failure mode")]

    use super::*;

    /// Witness and intent refusals keep their codes through every timelock mapper.
    #[test]
    fn the_submit_error_mappers_keep_a_witness_refusal() {
        for (error, code) in [
            (
                || SaError::LedgerWitnessUnavailable { reason: "fixed" },
                "smart_account.ledger_witness_unavailable",
            ),
            (
                || SaError::LedgerWitnessMismatch { reason: "fixed" },
                "simulation.divergence.ledger_skew",
            ),
            (
                || SaError::IntentRecordUnavailable {
                    class: "window_unavailable",
                },
                "submission.intent_record_unavailable",
            ),
            (
                || SaError::IntentBindingMismatch {
                    field: "signing_request",
                },
                "submission.intent_binding_mismatch",
            ),
        ] as [(fn() -> SaError, &str); 4]
        {
            for mapped in [
                schedule_submit_error(error(), "req"),
                cancel_submit_error(error(), "req"),
                execute_submit_error(error(), "req"),
            ] {
                assert_eq!(mapped.wire_code(), code, "{mapped:?}");
            }
        }
    }

    /// The reason for an unexpected return value names its variant and never
    /// renders the value, so a 10 KiB ledger payload yields a short reason.
    #[test]
    fn unexpected_return_reason_large_string_payload_is_bounded() {
        let value = crate::managers::signers::tests::large_string_scval();

        let reason = unexpected_return_reason("get_operation_ledger", "U32", &value);

        assert!(reason.len() < 256, "reason is {} bytes", reason.len());
        assert_eq!(
            reason,
            "get_operation_ledger returned unexpected ScVal (expected U32): String"
        );
        assert!(!reason.contains("ZZZZ"));
    }

    #[test]
    fn timelock_operation_id_hex_roundtrip() {
        let bytes = [0xabu8; 32];
        let id = TimelockOperationId::from_bytes(bytes);
        let hex = id.to_hex();
        assert_eq!(hex.len(), 64);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn timelock_operation_id_redacted_has_correct_format() {
        let bytes = [0u8; 32];
        let id = TimelockOperationId::from_bytes(bytes);
        let redacted = id.redacted();
        // Should be "00000000...00000000" (8 + 3 + 8 = 19 chars)
        assert!(redacted.contains("..."));
        let parts: Vec<&str> = redacted.splitn(2, "...").collect();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].len(), 8);
        assert_eq!(parts[1].len(), 8);
    }

    #[test]
    fn derive_schedule_salt_is_non_deterministic_on_different_inputs() {
        let salt1 = derive_schedule_salt("req-id-1", 1_000_000);
        let salt2 = derive_schedule_salt("req-id-2", 1_000_000);
        let salt3 = derive_schedule_salt("req-id-1", 1_000_001);
        assert_ne!(
            salt1, salt2,
            "different request_id must produce different salt"
        );
        assert_ne!(
            salt1, salt3,
            "different timestamp must produce different salt"
        );
    }

    #[test]
    fn derive_schedule_salt_is_deterministic_on_same_inputs() {
        let salt1 = derive_schedule_salt("req-id-fixed", 9_999_999);
        let salt2 = derive_schedule_salt("req-id-fixed", 9_999_999);
        assert_eq!(salt1, salt2, "same inputs must produce same salt");
    }

    #[test]
    fn extract_oz_error_code_parses_hash_prefix() {
        assert_eq!(extract_oz_error_code("Error(Contract, #4004)"), Some(4004));
        assert_eq!(extract_oz_error_code("Error(Contract, #4000)"), Some(4000));
        assert_eq!(extract_oz_error_code("no error code"), None);
    }

    #[test]
    fn extract_oz_error_code_parses_contract_error_suffix() {
        assert_eq!(
            extract_oz_error_code("HostError: Value(Status(ContractError(4006)))"),
            Some(4006)
        );
    }

    #[test]
    fn ready_ledger_to_state_view_unset() {
        assert_eq!(
            ready_ledger_to_state_view(UNSET_LEDGER),
            TimelockOperationStateView::Unset
        );
    }

    #[test]
    fn ready_ledger_to_state_view_done() {
        assert_eq!(
            ready_ledger_to_state_view(DONE_LEDGER),
            TimelockOperationStateView::Done
        );
    }

    #[test]
    fn ready_ledger_to_state_view_pending_is_waiting() {
        let state = ready_ledger_to_state_view(1000);
        assert_eq!(
            state,
            TimelockOperationStateView::Waiting {
                ready_ledger: 1000,
                current_ledger: 0
            },
            "pending ledger must map to Waiting {{ ready_ledger: 1000, current_ledger: 0 }}; got {state:?}"
        );
    }

    #[test]
    fn enrich_state_view_promotes_waiting_to_ready() {
        let state = TimelockOperationStateView::Waiting {
            ready_ledger: 100,
            current_ledger: 0,
        };
        let enriched = enrich_state_view_with_current_ledger(state, 150);
        assert_eq!(
            enriched,
            TimelockOperationStateView::Ready {
                ready_ledger: 100,
                current_ledger: 150,
            }
        );
    }

    #[test]
    fn enrich_state_view_keeps_waiting_if_not_ready() {
        let state = TimelockOperationStateView::Waiting {
            ready_ledger: 200,
            current_ledger: 0,
        };
        let enriched = enrich_state_view_with_current_ledger(state, 150);
        assert_eq!(
            enriched,
            TimelockOperationStateView::Waiting {
                ready_ledger: 200,
                current_ledger: 150,
            }
        );
    }

    #[test]
    fn classify_schedule_error_unauthorized() {
        let reason = classify_schedule_error("Error(Contract, #4004)");
        assert_eq!(reason, TimelockScheduleFailureReason::Unauthorized);
    }

    #[test]
    fn classify_cancel_error_not_scheduled_falls_through_to_other() {
        // OZ code 4006 (`OperationNotScheduled`) is unreachable from the canonical
        // cancel path (storage.rs:376-378, SHA a9c4216); code 4006 falls through
        // to `Other`.
        let reason = classify_cancel_error("Error(Contract, #4006)");
        assert_eq!(reason, TimelockCancelFailureReason::Other);
    }

    #[test]
    fn classify_execute_error_invalid_state() {
        let reason = classify_execute_error("Error(Contract, #4002)");
        assert_eq!(reason, TimelockExecuteFailureReason::InvalidOperationState);
    }

    #[test]
    fn decode_hex32_roundtrip() {
        let bytes = [0xdeu8; 32];
        let id = TimelockOperationId::from_bytes(bytes);
        let hex = id.to_hex();
        let decoded = stellar_agent_core::hex::decode_hex32(&hex).unwrap();
        assert_eq!(decoded, bytes);
    }

    // ── OperationNotReady current_ledger: Option<u32> ────────────────────────

    /// `OperationNotReady` with `current_ledger: None` represents the `Unset`
    /// case where no current-ledger value was meaningful at pre-check time.
    ///
    /// `current_ledger: None` makes `Unset` distinguishable from a genuine
    /// ledger-zero value.
    #[test]
    fn operation_not_ready_none_current_ledger_display() {
        use crate::error::TimelockExecuteFailureReason;
        let reason = TimelockExecuteFailureReason::OperationNotReady {
            observed_state: "Unset".to_owned(),
            current_ledger: None,
            ready_ledger: 0,
        };
        let display = reason.to_string();
        assert!(
            display.contains("unknown"),
            "None current_ledger must render as 'unknown'; got: {display}"
        );
        assert!(
            display.contains("Unset"),
            "Display must contain observed_state 'Unset'; got: {display}"
        );
    }

    /// `OperationNotReady` with `current_ledger: Some(n)` represents the
    /// `Waiting` case where the current ledger was fetched from the RPC.
    #[test]
    fn operation_not_ready_some_current_ledger_display() {
        use crate::error::TimelockExecuteFailureReason;
        let reason = TimelockExecuteFailureReason::OperationNotReady {
            observed_state: "Waiting".to_owned(),
            current_ledger: Some(4_900_000),
            ready_ledger: 5_000_000,
        };
        let display = reason.to_string();
        assert!(
            display.contains("4900000"),
            "Some(n) current_ledger must render the numeric value; got: {display}"
        );
        assert!(
            display.contains("Waiting"),
            "Display must contain observed_state 'Waiting'; got: {display}"
        );
        assert!(
            display.contains("5000000"),
            "Display must contain ready_ledger value; got: {display}"
        );
    }

    /// `OperationNotReady` with `current_ledger: None` serialises to JSON with
    /// `"current_ledger": null`, not `"current_ledger": 0`.
    #[test]
    fn operation_not_ready_none_serialises_as_null() {
        use crate::error::TimelockExecuteFailureReason;
        let reason = TimelockExecuteFailureReason::OperationNotReady {
            observed_state: "Unset".to_owned(),
            current_ledger: None,
            ready_ledger: 0,
        };
        let json = serde_json::to_string(&reason).unwrap();
        assert!(
            json.contains("\"current_ledger\":null"),
            "None must serialise as null, not 0; json: {json}"
        );
        assert!(
            !json.contains("\"current_ledger\":0"),
            "Should not serialise None as 0; json: {json}"
        );
    }

    /// `OperationNotReady` with `current_ledger: Some(n)` serialises to JSON with
    /// the numeric value, not null.
    #[test]
    fn operation_not_ready_some_serialises_as_number() {
        use crate::error::TimelockExecuteFailureReason;
        let reason = TimelockExecuteFailureReason::OperationNotReady {
            observed_state: "Waiting".to_owned(),
            current_ledger: Some(12_345),
            ready_ledger: 20_000,
        };
        let json = serde_json::to_string(&reason).unwrap();
        assert!(
            json.contains("\"current_ledger\":12345"),
            "Some(12345) must serialise as 12345; json: {json}"
        );
    }

    // ── list_pending fail-CLOSED ──────────────────────────────────────────────

    /// `list_pending` fails-CLOSED when `fetch_latest_ledger` returns `None`.
    ///
    /// An unreachable primary RPC (connection refused) causes `Server::get_latest_ledger`
    /// to fail, making `fetch_latest_ledger` return `None`. The function must return
    /// `SaError::TimelockListPendingFailed`.
    #[tokio::test]
    async fn list_pending_fails_closed_when_rpc_unreachable() {
        use std::sync::{Arc, Mutex};
        use stellar_agent_core::audit_log::writer::AuditWriter;

        let dir = tempfile::tempdir().expect("tempdir must succeed");
        let audit_path = dir.path().join("audit.jsonl");
        let audit_writer = Arc::new(Mutex::new(
            AuditWriter::open(audit_path, None).expect("AuditWriter::open must succeed"),
        ));

        // Port 1 on loopback is privileged / always refused in CI; StellarRpcClient::new
        // accepts the URL syntactically but get_latest_ledger will fail at connect time,
        // causing fetch_latest_ledger to return None.
        let result = list_pending(
            // Not a valid C-strkey: list_pending fetches the latest ledger before
            // it parses the timelock address, and the empty audit log leaves no
            // candidate for the per-op loop.
            "CTESTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACN7ALK",
            &audit_writer,
            "http://127.0.0.1:1",
            "http://127.0.0.1:1",
            "Test SDF Network ; September 2015",
            "test-req-fail-closed",
        )
        .await;

        match result {
            Err(SaError::TimelockListPendingFailed { redacted_reason }) => {
                assert!(
                    !redacted_reason.is_empty(),
                    "TimelockListPendingFailed must carry a non-empty reason"
                );
            }
            other => panic!(
                "expected SaError::TimelockListPendingFailed, got: {:?}",
                other
            ),
        }
    }

    /// An endpoint whose first operation state read answers `first` and every
    /// later one `later`. Its latest ledger is 1000, or an error without
    /// `ledger`.
    async fn state_endpoint([first, later]: [u32; 2], ledger: bool) -> wiremock::MockServer {
        use stellar_agent_test_support::signed_envelope::get_network_result;
        use stellar_xdr::WriteXdr as _;
        let reads = std::sync::atomic::AtomicUsize::new(0);
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(move |request: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let result = match body["method"].as_str().unwrap() {
                    "getNetwork" => {
                        get_network_result(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE)
                    }
                    "getLatestLedger" if !ledger => {
                        return wiremock::ResponseTemplate::new(200).set_body_json(
                            serde_json::json!({
                                "jsonrpc": "2.0", "id": body["id"],
                                "error": {"code": -32000, "message": "ledger unavailable"}
                            }),
                        );
                    }
                    "getLatestLedger" => serde_json::json!({
                        "id": "ab".repeat(32), "sequence": 1000, "protocolVersion": 27
                    }),
                    "simulateTransaction" => {
                        let ready_ledger =
                            match reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                                0 => first,
                                _ => later,
                            };
                        serde_json::json!({
                            "latestLedger": 1000,
                            "minResourceFee": "100",
                            "transactionData": stellar_xdr::SorobanTransactionData::default()
                                .to_xdr_base64(stellar_xdr::Limits::none())
                                .unwrap(),
                            "results": [{
                                "auth": [],
                                "xdr": ScVal::U32(ready_ledger)
                                    .to_xdr_base64(stellar_xdr::Limits::none())
                                    .unwrap(),
                            }],
                        })
                    }
                    other => panic!("unexpected method {other}"),
                };
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0", "id": body["id"], "result": result
                }))
            })
            .mount(&server)
            .await;
        server
    }

    /// The execute pre-check admits an operation both endpoints read as ready
    /// at the primary's latest ledger, and refuses every other state with its
    /// reason, and a ready operation when the latest ledger is unavailable.
    #[tokio::test]
    async fn the_execute_pre_check_admits_only_a_ready_operation() {
        for ready_ledger in [1000, 1001, UNSET_LEDGER, DONE_LEDGER] {
            let server = state_endpoint([ready_ledger; 2], true).await;
            let rpc = StellarRpcClient::new(&server.uri()).unwrap();
            let result = require_operation_ready(
                &rpc,
                &rpc,
                ZERO_CONTRACT,
                &TimelockOperationId::from_bytes([4; 32]),
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                "req-ready",
            )
            .await;
            match (ready_ledger, result) {
                (1000, Ok(())) => {}
                (
                    1001,
                    Err(SaError::TimelockExecuteFailed {
                        failure_reason:
                            TimelockExecuteFailureReason::OperationNotReady {
                                observed_state,
                                current_ledger: Some(1000),
                                ready_ledger: 1001,
                            },
                        redacted_reason,
                        ..
                    }),
                ) => {
                    assert_eq!(observed_state, "Waiting");
                    assert_eq!(
                        redacted_reason,
                        "operation is Waiting; ready at ledger 1001, current 1000"
                    );
                }
                (
                    UNSET_LEDGER,
                    Err(SaError::TimelockExecuteFailed {
                        failure_reason:
                            TimelockExecuteFailureReason::OperationNotReady {
                                observed_state,
                                current_ledger: None,
                                ready_ledger: 0,
                            },
                        ..
                    }),
                ) => assert_eq!(observed_state, "Unset"),
                (
                    DONE_LEDGER,
                    Err(SaError::TimelockExecuteFailed {
                        failure_reason: TimelockExecuteFailureReason::InvalidOperationState,
                        ..
                    }),
                ) => {}
                (ready_ledger, other) => panic!("ready ledger {ready_ledger}: {other:?}"),
            }
        }

        // The identity and state reads succeed; only `getLatestLedger` fails.
        let server = state_endpoint([1000; 2], false).await;
        let rpc = StellarRpcClient::new(&server.uri()).unwrap();
        let result = require_operation_ready(
            &rpc,
            &rpc,
            ZERO_CONTRACT,
            &TimelockOperationId::from_bytes([4; 32]),
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            "req-ready",
        )
        .await;
        let Err(SaError::TimelockExecuteFailed {
            failure_reason: TimelockExecuteFailureReason::SimulationFailed,
            redacted_reason,
            ..
        }) = &result
        else {
            panic!("an unavailable latest ledger refuses: {result:?}")
        };
        assert_eq!(
            redacted_reason,
            "fetch_latest_ledger returned None for primary RPC; cannot determine operation readiness"
        );
    }

    /// While the endpoints read different states the pre-check reads the pair
    /// again: a secondary that catches up admits the operation, and one that
    /// does not is a divergence.
    #[tokio::test(start_paused = true)]
    async fn the_state_pair_is_read_again_while_it_differs() {
        use stellar_agent_test_support::rpc_request_count;
        use stellar_agent_test_support::timing::{ClockHold, RpcAnswers, drive_call};
        let _hold = ClockHold::new();
        let operation_id = TimelockOperationId::from_bytes([4; 32]);
        let primary = state_endpoint([1000; 2], true).await;
        let primary_rpc = StellarRpcClient::new(&primary.uri()).unwrap();

        let late = state_endpoint([UNSET_LEDGER, 1000], true).await;
        let late_rpc = StellarRpcClient::new(&late.uri()).unwrap();
        let start = tokio::time::Instant::now();
        // Each read of the pair takes four answers: the identity and the state
        // of both endpoints.
        let (answers, _count) = RpcAnswers::count();
        drive_call(
            require_operation_ready(
                &primary_rpc,
                &late_rpc,
                ZERO_CONTRACT,
                &operation_id,
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                "req-late",
            ),
            |probe| async move {
                let pause = start + Duration::from_secs(1);
                answers.wake_after(4, &probe, pause, "the pause").await;
            },
        )
        .await
        .unwrap();
        assert_eq!(rpc_request_count(&primary, "simulateTransaction").await, 2);
        assert_eq!(rpc_request_count(&late, "simulateTransaction").await, 2);

        let behind = state_endpoint([UNSET_LEDGER; 2], true).await;
        let behind_rpc = StellarRpcClient::new(&behind.uri()).unwrap();
        let start = tokio::time::Instant::now();
        let deadline = start + Duration::from_millis(1_900);
        let (answers, _count) = RpcAnswers::count();
        let result = drive_call(
            query_operation_state_cross_rpc(
                &primary_rpc,
                &behind_rpc,
                ZERO_CONTRACT,
                &operation_id,
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                deadline,
                "req-behind",
            ),
            |probe| async move {
                let pause = start + Duration::from_secs(1);
                answers.wake_after(4, &probe, pause, "the pause").await;
                answers
                    .wake_after(8, &probe, deadline, "the deadline")
                    .await;
            },
        )
        .await;
        assert_eq!(tokio::time::Instant::now(), deadline);
        assert!(
            matches!(result, Err(SaError::NetworkRpcDivergence { .. })),
            "{result:?}"
        );
        // Two for each of the two calls.
        assert_eq!(rpc_request_count(&primary, "simulateTransaction").await, 4);
        assert_eq!(rpc_request_count(&behind, "simulateTransaction").await, 2);
    }

    // ── cross_confirm_event over getTransaction answers ─────────────────────

    /// Timelock contract the cross-confirmation fixtures emit from.
    const EVENT_TIMELOCK: &str = "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526";
    /// Transaction hash the fixtures confirm.
    const EVENT_TX_HASH: &str = "abababababababababababababababababababababababababababababababab";

    /// Base64 of an `OperationScheduled` event for `operation_id` emitted by
    /// [`EVENT_TIMELOCK`].
    fn scheduled_event_b64(operation_id: &TimelockOperationId) -> String {
        crate::test_helpers::timelock_event_b64(EVENT_TIMELOCK, "operation_scheduled", operation_id)
    }

    /// Serves a `getTransaction` answer with `status`, carrying `events` as its
    /// `contractEventsXdr` and a result meta with discriminant 99, which the
    /// current XDR cannot decode.
    async fn serve_events(status: &str, events: serde_json::Value) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::body_partial_json(serde_json::json!({
                "method": "getTransaction",
            })))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({
                    "status": status,
                    "txHash": EVENT_TX_HASH,
                    "ledger": 900,
                    "createdAt": "1700000000",
                    "resultMetaXdr": "AAAAYw==",
                    "events": {"contractEventsXdr": events},
                }),
            ))
            .mount(&server)
            .await;
        server
    }

    /// Each endpoint's failure keeps its role, one method prefix, and the
    /// complete diagnostic with credentials scrubbed.
    #[tokio::test(start_paused = true)]
    async fn cross_confirm_event_names_get_transaction_once() {
        use stellar_agent_test_support::timing::{ClockHold, RpcAnswers, drive_call};
        let _hold = ClockHold::new();
        let operation_id = TimelockOperationId::from_bytes([0x5a; 32]);
        let healthy = serve_events(
            "SUCCESS",
            serde_json::json!([[scheduled_event_b64(&operation_id)]]),
        )
        .await;
        let failing = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::body_partial_json(serde_json::json!({
                "method": "getTransaction",
            })))
            .respond_with(|request: &wiremock::Request| {
                let body: serde_json::Value = request.body_json().expect("JSON-RPC request");
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "error": {
                        "code": -32000,
                        "message": "upstream https://user:SERVERSECRET@archive.example.com:8443/rpc?token=SERVERSECRET failed",
                    },
                }))
            })
            .expect(2)
            .mount(&failing)
            .await;
        let failing_rpc = format!(
            "http://operator:ENDPOINTSECRET@{}/rpc?token=ENDPOINTSECRET#fragment",
            failing.address()
        );
        let healthy_rpc = healthy.uri();

        for (role, primary, secondary) in [
            ("primary", &failing_rpc, &healthy_rpc),
            ("secondary", &healthy_rpc, &failing_rpc),
        ] {
            // Shorter than the pause, so each endpoint is asked once.
            let deadline = tokio::time::Instant::now() + Duration::from_millis(900);
            let (answers, _count) = RpcAnswers::count();
            let outcome = drive_call(
                cross_confirm_event(
                    TimelockEvent::Scheduled,
                    EVENT_TX_HASH,
                    &operation_id,
                    EVENT_TIMELOCK,
                    [primary, secondary],
                    deadline,
                    "req-rpc-error",
                ),
                |probe| async move {
                    answers
                        .wake_after(2, &probe, deadline, "the deadline")
                        .await;
                },
            )
            .await;
            assert_eq!(tokio::time::Instant::now(), deadline, "{role}");
            let Err(CrossConfirmError::EventMissing(reason)) = outcome else {
                panic!("an RPC error must fail event confirmation");
            };
            assert_eq!(
                reason,
                format!(
                    r#"{role} RPC endpoint '{}' is unreachable: getTransaction failed: "ErrorObject {{ code: ServerError(-32000), message: \"upstream archive.example.com:8443 failed\", data: None }}""#,
                    failing.uri()
                )
            );
            assert_eq!(reason.matches("getTransaction failed").count(), 1, "{role}");
        }
        failing.verify().await;
    }

    /// The expected event in `contractEventsXdr` confirms on both endpoints
    /// even though neither answer's meta decodes.
    #[tokio::test]
    async fn cross_confirm_event_reads_contract_events_independent_of_meta() {
        let operation_id = TimelockOperationId::from_bytes([0x5a; 32]);
        let events = serde_json::json!([[scheduled_event_b64(&operation_id)]]);
        let primary = serve_events("SUCCESS", events.clone()).await;
        let secondary = serve_events("SUCCESS", events).await;

        let outcome = cross_confirm_event(
            TimelockEvent::Scheduled,
            EVENT_TX_HASH,
            &operation_id,
            EVENT_TIMELOCK,
            [&primary.uri(), &secondary.uri()],
            tokio::time::Instant::now() + Duration::from_secs(20),
            "req-events",
        )
        .await;

        match outcome {
            Ok(()) => {}
            Err(CrossConfirmError::EventMissing(reason)) => {
                panic!("the event must confirm on both endpoints: {reason}")
            }
            Err(CrossConfirmError::Divergence { .. }) => {
                panic!("the event must confirm on both endpoints, not diverge")
            }
        }
    }

    /// An endpoint that is a ledger behind confirms with its second answer,
    /// whichever role it has.
    #[tokio::test]
    async fn cross_confirm_event_waits_for_an_endpoint_that_is_behind() {
        let operation_id = TimelockOperationId::from_bytes([0x5d; 32]);
        let events = serde_json::json!([[scheduled_event_b64(&operation_id)]]);
        for late_is_primary in [false, true] {
            let prompt = serve_events("SUCCESS", events.clone()).await;
            let late = serve_events("SUCCESS", events.clone()).await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({"status": "NOT_FOUND"}),
                ))
                .with_priority(1)
                .up_to_n_times(1)
                .mount(&late)
                .await;
            let (prompt_uri, late_uri) = (prompt.uri(), late.uri());
            let outcome = cross_confirm_event(
                TimelockEvent::Scheduled,
                EVENT_TX_HASH,
                &operation_id,
                EVENT_TIMELOCK,
                if late_is_primary {
                    [&late_uri, &prompt_uri]
                } else {
                    [&prompt_uri, &late_uri]
                },
                tokio::time::Instant::now() + Duration::from_secs(20),
                "req-late",
            )
            .await;
            assert!(outcome.is_ok(), "late primary: {late_is_primary}");
            assert_eq!(prompt.received_requests().await.unwrap().len(), 1);
            assert_eq!(late.received_requests().await.unwrap().len(), 2);
        }
    }

    /// Only a `SUCCESS` answer holds the event. A secondary that knows the
    /// transaction without it diverges after one request, and one that never
    /// knows the transaction diverges at the deadline after a second request.
    #[tokio::test(start_paused = true)]
    async fn cross_confirm_event_diverges_from_an_endpoint_without_the_event() {
        use stellar_agent_test_support::timing::{ClockHold, RpcAnswers, drive_call};
        let _hold = ClockHold::new();
        let operation_id = TimelockOperationId::from_bytes([0x5e; 32]);
        let events = serde_json::json!([[scheduled_event_b64(&operation_id)]]);
        let primary = serve_events("SUCCESS", events.clone()).await;
        let limit = Duration::from_millis(1_900);
        for (status, events, requests, waited) in [
            ("SUCCESS", serde_json::json!([[]]), 1, Duration::ZERO),
            ("FAILED", events.clone(), 1, Duration::ZERO),
            ("NOT_FOUND", events, 2, limit),
        ] {
            let secondary = serve_events(status, events).await;
            let (primary_uri, secondary_uri) = (primary.uri(), secondary.uri());
            let start = tokio::time::Instant::now();
            let deadline = start + limit;
            let (answers, _count) = RpcAnswers::count();
            let outcome = drive_call(
                cross_confirm_event(
                    TimelockEvent::Scheduled,
                    EVENT_TX_HASH,
                    &operation_id,
                    EVENT_TIMELOCK,
                    [&primary_uri, &secondary_uri],
                    deadline,
                    "req-diverges",
                ),
                |probe| async move {
                    let pause = start + Duration::from_secs(1);
                    answers.wake_after(2, &probe, pause, "the pause").await;
                    answers
                        .wake_after(3, &probe, deadline, "the deadline")
                        .await;
                },
            )
            .await;
            assert_eq!(start.elapsed(), waited, "{status}");
            assert!(
                matches!(
                    outcome,
                    Err(CrossConfirmError::Divergence {
                        primary_present: true,
                        secondary_present: false,
                        ..
                    })
                ),
                "{status}"
            );
            assert_eq!(
                secondary.received_requests().await.unwrap().len(),
                requests,
                "{status}"
            );
        }
    }

    /// An event in `contractEventsXdr` that does not decode fails the
    /// cross-confirmation closed with the typed decode error, even when the
    /// expected event precedes it and the other endpoint confirms.
    #[tokio::test]
    async fn cross_confirm_event_undecodable_event_fails_closed() {
        let operation_id = TimelockOperationId::from_bytes([0x5b; 32]);
        let good = scheduled_event_b64(&operation_id);
        let primary = serve_events("SUCCESS", serde_json::json!([[good.clone(), "AAAA"]])).await;
        let secondary = serve_events("SUCCESS", serde_json::json!([[good]])).await;

        let outcome = cross_confirm_event(
            TimelockEvent::Scheduled,
            EVENT_TX_HASH,
            &operation_id,
            EVENT_TIMELOCK,
            [&primary.uri(), &secondary.uri()],
            tokio::time::Instant::now() + Duration::from_secs(20),
            "req-undecodable",
        )
        .await;

        match outcome {
            Err(CrossConfirmError::EventMissing(reason)) => assert_eq!(
                reason,
                "primary contract events do not decode: RPC method 'getTransaction' returned \
                 a malformed response: contractEventsXdr[0][1] does not decode: failed to fill \
                 whole buffer"
            ),
            Ok(()) => panic!("an undecodable event must fail the confirmation"),
            Err(CrossConfirmError::Divergence { .. }) => {
                panic!("an undecodable event is a typed error, not a divergence")
            }
        }
    }

    /// `event` confirms on endpoints that emit `topic` and logs the first 16
    /// characters of the hash with the event's name; endpoints that emit
    /// another topic refuse, naming the event and the hash cut to its first
    /// and last 8 characters.
    fn assert_event_confirms_by_its_topic(event: TimelockEvent, topic: &str, name: &str) {
        let operation_id = TimelockOperationId::from_bytes([0x5c; 32]);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut outcomes = None;
        let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
            outcomes = Some(runtime.block_on(async {
                let emitting = serve_events(
                    "SUCCESS",
                    serde_json::json!([[crate::test_helpers::timelock_event_b64(
                        EVENT_TIMELOCK,
                        topic,
                        &operation_id
                    )]]),
                )
                .await;
                let other = serve_events(
                    "SUCCESS",
                    serde_json::json!([[crate::test_helpers::timelock_event_b64(
                        EVENT_TIMELOCK,
                        "operation_other",
                        &operation_id
                    )]]),
                )
                .await;
                let (emitting, other) = (emitting.uri(), other.uri());
                (
                    cross_confirm_event(
                        event,
                        EVENT_TX_HASH,
                        &operation_id,
                        EVENT_TIMELOCK,
                        [&emitting; 2],
                        tokio::time::Instant::now() + Duration::from_secs(20),
                        "req-event",
                    )
                    .await,
                    cross_confirm_event(
                        event,
                        EVENT_TX_HASH,
                        &operation_id,
                        EVENT_TIMELOCK,
                        [&other; 2],
                        tokio::time::Instant::now() + Duration::from_secs(20),
                        "req-event",
                    )
                    .await,
                )
            }));
        });
        let (confirmed, missing) = outcomes.unwrap();
        assert!(confirmed.is_ok(), "{name} confirms by {topic}");
        let Err(CrossConfirmError::EventMissing(reason)) = missing else {
            panic!("{name} does not confirm by another topic")
        };
        assert_eq!(
            reason,
            format!(
                "event '{name}' with operation_id {} not found in the contract events of tx \
                 abababab...abababab (checked primary and secondary RPCs)",
                operation_id.redacted()
            )
        );
        assert!(
            logs.contains(&format!(
                "tx_hash={} event_kind={name} ",
                &EVENT_TX_HASH[..16]
            )),
            "{logs}"
        );
    }

    #[test]
    fn cross_confirm_event_confirms_a_scheduled_operation_by_its_topic() {
        assert_event_confirms_by_its_topic(
            TimelockEvent::Scheduled,
            "operation_scheduled",
            "OperationScheduled",
        );
    }

    #[test]
    fn cross_confirm_event_confirms_a_cancelled_operation_by_its_topic() {
        assert_event_confirms_by_its_topic(
            TimelockEvent::Cancelled,
            "operation_cancelled",
            "OperationCancelled",
        );
    }

    #[test]
    fn cross_confirm_event_confirms_an_executed_operation_by_its_topic() {
        assert_event_confirms_by_its_topic(
            TimelockEvent::Executed,
            "operation_executed",
            "OperationExecuted",
        );
    }

    /// A hash of 16 characters or more keeps its first and last 8 characters;
    /// a shorter one stays whole.
    #[test]
    fn redact_hash_first8_last8_cuts_from_sixteen_characters() {
        assert_eq!(
            redact_hash_first8_last8("0123456789abcdef"),
            "01234567...89abcdef"
        );
        assert_eq!(
            redact_hash_first8_last8(&"0123456789abcdef".repeat(4)),
            "01234567...89abcdef"
        );
        assert_eq!(
            redact_hash_first8_last8("0123456789abcde"),
            "0123456789abcde"
        );
    }

    // ── Timelock audit rows ─────────────────────────────────────────────────

    /// A 64-character hash with distinct ends; its redaction is
    /// `11112222...33334444`.
    fn audit_tx_hash() -> String {
        format!("11112222{}33334444", "0".repeat(48))
    }

    /// The one row of kind `kind` in the audit log of `dir`.
    fn audit_row(dir: &tempfile::TempDir, kind: &str) -> serde_json::Value {
        let rows: Vec<serde_json::Value> = std::fs::read_to_string(dir.path().join("audit.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|row| row["kind"] == kind)
            .collect();
        let [row] = <[serde_json::Value; 1]>::try_from(rows).unwrap();
        row
    }

    /// The scheduled row carries the timelock, the target and the proposer
    /// cut to their first and last 5 characters, the hash cut to its first
    /// and last 8, and no chain.
    #[test]
    fn the_scheduled_row_redacts_its_addresses_and_hash() {
        let dir = tempfile::tempdir().unwrap();
        let writer = audit_writer(&dir);
        let proposer = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x51; 32]);
        emit_scheduled_audit(
            &writer,
            &TimelockOperationId::from_bytes([6; 32]),
            EVENT_TIMELOCK,
            ZERO_CONTRACT,
            "upgrade",
            10,
            &proposer,
            &audit_tx_hash(),
            "req-scheduled",
        )
        .unwrap();
        let row = audit_row(&dir, "sa_timelock_scheduled");
        assert_eq!(
            row["timelock_contract_redacted"],
            redact_strkey_first5_last5(EVENT_TIMELOCK)
        );
        assert_eq!(
            row["target_redacted"],
            redact_strkey_first5_last5(ZERO_CONTRACT)
        );
        assert_eq!(
            row["proposer_redacted"],
            redact_strkey_first5_last5(&proposer)
        );
        assert_eq!(row["schedule_tx_hash_redacted"], "11112222...33334444");
        assert_eq!(row["chain_id"], serde_json::Value::Null);
    }

    /// The cancelled row carries the timelock and the canceller cut to their
    /// first and last 5 characters, the hash cut to its first and last 8,
    /// and no chain.
    #[test]
    fn the_cancelled_row_redacts_its_addresses_and_hash() {
        let dir = tempfile::tempdir().unwrap();
        let writer = audit_writer(&dir);
        let canceller =
            stellar_agent_test_support::signed_envelope::account_id_for_seed([0x51; 32]);
        emit_cancelled_audit(
            &writer,
            &TimelockOperationId::from_bytes([6; 32]),
            EVENT_TIMELOCK,
            &canceller,
            &audit_tx_hash(),
            "req-cancelled",
        )
        .unwrap();
        let row = audit_row(&dir, "sa_timelock_cancelled");
        assert_eq!(
            row["timelock_contract_redacted"],
            redact_strkey_first5_last5(EVENT_TIMELOCK)
        );
        assert_eq!(
            row["canceller_redacted"],
            redact_strkey_first5_last5(&canceller)
        );
        assert_eq!(row["cancel_tx_hash_redacted"], "11112222...33334444");
        assert_eq!(row["chain_id"], serde_json::Value::Null);
    }

    /// The executed row carries the timelock cut to its first and last 5
    /// characters, no executor, the hash cut to its first and last 8, and no
    /// chain.
    #[test]
    fn the_executed_row_redacts_its_address_and_hash() {
        let dir = tempfile::tempdir().unwrap();
        let writer = audit_writer(&dir);
        emit_executed_audit(
            &writer,
            &TimelockOperationId::from_bytes([6; 32]),
            EVENT_TIMELOCK,
            &audit_tx_hash(),
            "req-executed",
        )
        .unwrap();
        let row = audit_row(&dir, "sa_timelock_executed");
        assert_eq!(
            row["timelock_contract_redacted"],
            redact_strkey_first5_last5(EVENT_TIMELOCK)
        );
        assert_eq!(row["executor_redacted"], serde_json::Value::Null);
        assert_eq!(row["execute_tx_hash_redacted"], "11112222...33334444");
        assert_eq!(row["chain_id"], serde_json::Value::Null);
    }

    /// The divergence row carries the timelock cut to its first and last 5
    /// characters, the hash cut to its first and last 8, and no chain.
    #[test]
    fn the_divergence_row_redacts_its_address_and_hash() {
        let dir = tempfile::tempdir().unwrap();
        let writer = audit_writer(&dir);
        emit_timelock_divergence_audit(
            &writer,
            EVENT_TIMELOCK,
            &TimelockOperationId::from_bytes([6; 32]),
            &audit_tx_hash(),
            "cancel",
            true,
            false,
            "req-divergence",
        );
        let row = audit_row(&dir, "sa_timelock_divergence_post_submit");
        assert_eq!(
            row["smart_account_redacted"],
            redact_strkey_first5_last5(EVENT_TIMELOCK)
        );
        assert_eq!(row["tx_hash_redacted"], "11112222...33334444");
        assert_eq!(row["chain_id"], serde_json::Value::Null);
    }

    // ── Operation encoding refusals ─────────────────────────────────────────

    /// An operation whose timelock or target is not a C-strkey, or whose
    /// function name exceeds the 32-byte symbol limit, is refused with the
    /// part that does not encode.
    #[test]
    fn an_operation_that_does_not_encode_names_the_part() {
        let account = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x51; 32]);
        let refusal = |timelock: &str, target: &str, function: &str| {
            encode_operation(timelock, target, function, &[], &[2; 32], &[3; 32])
                .err()
                .unwrap_or_else(|| panic!("{timelock} {target} {function} encodes"))
        };
        assert!(
            refusal(&account, ZERO_CONTRACT, "upgrade")
                .starts_with("timelock address parse failed: "),
        );
        assert!(
            refusal(ZERO_CONTRACT, &account, "upgrade")
                .starts_with("target address parse failed: "),
        );
        assert!(
            refusal(ZERO_CONTRACT, ZERO_CONTRACT, &"f".repeat(33))
                .starts_with("function symbol encoding failed: "),
        );
        assert!(
            encode_operation(
                ZERO_CONTRACT,
                ZERO_CONTRACT,
                &"f".repeat(32),
                &[],
                &[2; 32],
                &[3; 32]
            )
            .is_ok()
        );
    }

    // ── Mainnet refusal before the signer and the endpoint ──────────────────

    /// A signer whose every method panics, so any use of it fails the test
    /// that holds it.
    struct PanickingSigner;

    #[async_trait::async_trait]
    impl Signer for PanickingSigner {
        async fn sign_tx_payload(
            &self,
            _: &stellar_agent_network::signing::TxSigningPayload,
        ) -> Result<[u8; 64], stellar_agent_core::WalletError> {
            panic!("a refused mainnet timelock call must not reach sign_tx_payload")
        }
        async fn sign_auth_digest(
            &self,
            _: &stellar_agent_network::signing::SmartAccountAuthDigest,
        ) -> Result<[u8; 64], stellar_agent_core::WalletError> {
            panic!("a refused mainnet timelock call must not reach sign_auth_digest")
        }
        async fn sign_soroban_address_auth_payload(
            &self,
            _: &stellar_agent_network::signing::SorobanAuthPayload,
        ) -> Result<[u8; 64], stellar_agent_core::WalletError> {
            panic!(
                "a refused mainnet timelock call must not reach sign_soroban_address_auth_payload"
            )
        }
        async fn sign_message(
            &self,
            _: &stellar_agent_network::signing::MessagePayload,
        ) -> Result<[u8; 64], stellar_agent_core::WalletError> {
            panic!("a refused mainnet timelock call must not reach sign_message")
        }
        async fn sign_webauthn_assertion(
            &self,
            _: &stellar_agent_network::signing::SmartAccountAuthDigest,
            _: &[u8],
        ) -> Result<stellar_agent_network::WebAuthnAssertion, stellar_agent_core::WalletError>
        {
            panic!("a refused mainnet timelock call must not reach sign_webauthn_assertion")
        }
        async fn public_key(
            &self,
        ) -> Result<stellar_strkey::ed25519::PublicKey, stellar_agent_core::WalletError> {
            panic!("a refused mainnet timelock call must not reach public_key")
        }
    }

    const ZERO_CONTRACT: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";

    /// The `upgrade(9)` operation of [`ZERO_CONTRACT`] on itself, with
    /// predecessor `[2; 32]` and salt `[3; 32]`.
    fn upgrade_operation() -> TimelockOperation {
        encode_operation(
            ZERO_CONTRACT,
            ZERO_CONTRACT,
            "upgrade",
            &[ScVal::U32(9)],
            &[2; 32],
            &[3; 32],
        )
        .unwrap()
    }

    fn audit_writer(dir: &tempfile::TempDir) -> Arc<Mutex<AuditWriter>> {
        Arc::new(Mutex::new(
            AuditWriter::open(dir.path().join("audit.jsonl"), None).unwrap(),
        ))
    }

    async fn assert_no_requests(mock: &wiremock::MockServer) {
        assert!(
            mock.received_requests().await.unwrap().is_empty(),
            "a refused mainnet timelock call must send no request"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn schedule_identity_is_frozen_before_admission() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use stellar_agent_network::signing::test_doubles::CountingSigner;
        use stellar_agent_test_support::signed_envelope::{
            account_id_for_seed, get_network_result, ledger_entries_result_for,
        };
        use stellar_xdr::{ReadXdr as _, WriteXdr as _};
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};
        stellar_agent_test_support::keyring_mock::install().unwrap();
        async fn endpoint(byte: u8) -> MockServer {
            let server = MockServer::start().await;
            Mock::given(method("POST")).respond_with(move |request: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let result = match body["method"].as_str().unwrap() {
                    "getNetwork" => get_network_result(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE),
                    "getLatestLedger" => serde_json::json!({"id":"ab".repeat(32),"sequence":1000,"protocolVersion":27}),
                    "getLedgerEntries" => ledger_entries_result_for(&[account_id_for_seed([0x51;32]).as_str()]),
                    "simulateTransaction" => serde_json::json!({"latestLedger":1000,"minResourceFee":"100","transactionData":stellar_xdr::SorobanTransactionData::default().to_xdr_base64(stellar_xdr::Limits::none()).unwrap(),"results":[{"auth":[],"xdr":ScVal::Bytes(vec![byte;32].try_into().unwrap()).to_xdr_base64(stellar_xdr::Limits::none()).unwrap()}]}),
                    _ => panic!("only unsigned checked hash requests precede divergence"),
                };
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"jsonrpc":"2.0","id":body["id"],"result":result}))
            }).mount(&server).await;
            server
        }
        struct CountingRecorder {
            inner: crate::signing::intent_test_helpers::NoLimitRecorder,
            admissions: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl stellar_agent_network::SubmissionRecorder for CountingRecorder {
            async fn admit_signed_intent(
                &self,
                plan: &stellar_agent_network::SignedIntentPlan,
            ) -> Result<stellar_agent_network::IntentProof, stellar_agent_core::WalletError>
            {
                self.admissions.fetch_add(1, Ordering::SeqCst);
                self.inner.admit_signed_intent(plan).await
            }
            async fn cancel_unexposed(
                &self,
                proof: stellar_agent_network::IntentProof,
            ) -> Result<(), stellar_agent_core::WalletError> {
                self.inner.cancel_unexposed(proof).await
            }
            async fn pre_send_bound(
                &self,
                intent: &stellar_agent_network::SubmissionIntent,
                binding: &stellar_agent_network::IntentBinding<'_>,
            ) -> Result<(), stellar_agent_core::WalletError> {
                self.inner.pre_send_bound(intent, binding).await
            }
            async fn pre_send(
                &self,
                intent: &stellar_agent_network::SubmissionIntent,
            ) -> Result<(), stellar_agent_core::WalletError> {
                self.inner.pre_send(intent).await
            }
            async fn outcome(
                &self,
                intent: &stellar_agent_network::SubmissionIntent,
                outcome: &stellar_agent_network::SubmissionOutcome,
            ) {
                self.inner.outcome(intent, outcome).await;
            }
        }
        let primary = endpoint(7).await;
        let agreed = endpoint(7).await;
        let hash = simulate_hash_operation(
            ZERO_CONTRACT,
            &upgrade_operation(),
            &primary.uri(),
            &stellar_agent_test_support::second_loopback_host(&agreed.uri()),
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            "hash-agree",
            TimelockVerb::Schedule,
        )
        .await
        .unwrap();
        assert_eq!(hash.inner, [7; 32]);
        let requests_a = primary.received_requests().await.unwrap();
        let requests_b = agreed.received_requests().await.unwrap();
        let simulation = |requests: &[wiremock::Request]| {
            assert_eq!(requests.len(), 2);
            let bodies: Vec<serde_json::Value> = requests
                .iter()
                .map(|r| serde_json::from_slice(&r.body).unwrap())
                .collect();
            assert_eq!(bodies[0]["method"], "getNetwork");
            assert_eq!(bodies[1]["method"], "simulateTransaction");
            bodies[1]["params"]["transaction"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let a = simulation(&requests_a);
        assert_eq!(a, simulation(&requests_b));
        let stellar_xdr::TransactionEnvelope::Tx(tx) =
            stellar_xdr::TransactionEnvelope::from_xdr_base64(&a, stellar_xdr::Limits::none())
                .unwrap()
        else {
            panic!("V1")
        };
        assert!(tx.signatures.is_empty());
        let stellar_xdr::OperationBody::InvokeHostFunction(op) = &tx.tx.operations[0].body else {
            panic!("invoke")
        };
        let HostFunction::InvokeContract(call) = &op.host_function else {
            panic!("contract")
        };
        let zero = ScAddress::Contract(stellar_xdr::ContractId(Hash(
            stellar_strkey::Contract::from_string(ZERO_CONTRACT)
                .unwrap()
                .0,
        )));
        assert_eq!(call.contract_address, zero);
        assert_eq!(
            call.args.as_slice(),
            [
                ScVal::Address(zero),
                ScVal::Symbol("upgrade".try_into().unwrap()),
                ScVal::Vec(Some(ScVec(vec![ScVal::U32(9)].try_into().unwrap()))),
                ScVal::Bytes(vec![2; 32].try_into().unwrap()),
                ScVal::Bytes(vec![3; 32].try_into().unwrap()),
            ]
        );
        let direct_primary = endpoint(7).await;
        let direct_divergent = endpoint(8).await;
        let mismatch = simulate_hash_operation(
            ZERO_CONTRACT,
            &upgrade_operation(),
            &direct_primary.uri(),
            &stellar_agent_test_support::second_loopback_host(&direct_divergent.uri()),
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            "direct-hash-divergence",
            TimelockVerb::Schedule,
        )
        .await;
        let Err(SaError::NetworkRpcDivergence {
            smart_account_redacted,
            primary_view_digest_first8,
            secondary_view_digest_first8,
            ..
        }) = &mismatch
        else {
            panic!("a divergent checked hash pair refuses before admission: {mismatch:?}")
        };
        assert_eq!(
            smart_account_redacted.as_str(),
            redact_strkey_first5_last5(ZERO_CONTRACT)
        );
        assert_eq!(
            [
                primary_view_digest_first8.as_str(),
                secondary_view_digest_first8
            ],
            [7u8, 8].map(|byte| hex::encode(&Sha256::digest([byte; 32])[..8]))
        );
        assert_eq!(
            mismatch.err().unwrap().wire_code(),
            "network.rpc_divergence"
        );
        assert_eq!(
            simulation(&direct_primary.received_requests().await.unwrap()),
            simulation(&direct_divergent.received_requests().await.unwrap())
        );
        let divergent = endpoint(8).await;
        let signer = CountingSigner::new([0x51; 32]);
        let recorder = CountingRecorder {
            inner: crate::signing::intent_test_helpers::NoLimitRecorder,
            admissions: AtomicUsize::new(0),
        };
        let dir = tempfile::tempdir().unwrap();
        let writer = audit_writer(&dir);
        let error = schedule_upgrade(
            TimelockScheduleArgs::builder()
                .submission_recorder(&recorder)
                .timelock_contract_strkey(ZERO_CONTRACT)
                .target_strkey(ZERO_CONTRACT)
                .function("upgrade")
                .delay_ledgers(10)
                .signer(&signer)
                .primary_rpc_url(&primary.uri())
                .secondary_rpc_url(&stellar_agent_test_support::second_loopback_host(
                    &divergent.uri(),
                ))
                .network_passphrase(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE)
                .audit_writer(&writer)
                .request_id("hash-divergence")
                .build(),
        )
        .await
        .err()
        .unwrap()
        .error;
        assert!(
            matches!(error, SaError::NetworkRpcDivergence { .. }),
            "{error:?}"
        );
        assert_eq!(error.wire_code(), "network.rpc_divergence");
        assert_eq!(recorder.admissions.load(Ordering::SeqCst), 0);
        assert_eq!(signer.sign_calls(), 0);
        let requests = divergent.received_requests().await.unwrap();
        let transaction = simulation(&requests);
        let stellar_xdr::TransactionEnvelope::Tx(tx) =
            stellar_xdr::TransactionEnvelope::from_xdr_base64(
                transaction,
                stellar_xdr::Limits::none(),
            )
            .unwrap()
        else {
            panic!("V1")
        };
        let stellar_xdr::OperationBody::InvokeHostFunction(op) = &tx.tx.operations[0].body else {
            panic!("invoke")
        };
        let HostFunction::InvokeContract(call) = &op.host_function else {
            panic!("contract")
        };
        assert_eq!(call.function_name.0.as_slice(), b"hash_operation");
        assert!(op.auth.is_empty());
        assert!(tx.signatures.is_empty());
    }

    #[tokio::test]
    async fn schedule_upgrade_refuses_mainnet_before_signer_and_request() {
        let mock = wiremock::MockServer::start().await;
        let uri = mock.uri();
        let dir = tempfile::tempdir().unwrap();
        let writer = audit_writer(&dir);
        let args = TimelockScheduleArgs::builder()
            .submission_recorder(&crate::signing::intent_test_helpers::NoLimitRecorder)
            .timelock_contract_strkey(ZERO_CONTRACT)
            .target_strkey(ZERO_CONTRACT)
            .function("upgrade")
            .delay_ledgers(10)
            .signer(&PanickingSigner)
            .primary_rpc_url(&uri)
            .secondary_rpc_url(&uri)
            .network_passphrase(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
            .audit_writer(&writer)
            .request_id("req-mainnet-schedule")
            .build();
        let err = schedule_upgrade(args).await.err().unwrap().error;
        assert!(
            matches!(err, SaError::MainnetWriteForbidden),
            "expected the mainnet refusal, got {err:?}"
        );
        assert_eq!(err.wire_code(), "network.mainnet_write_forbidden");
        assert_no_requests(&mock).await;
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn cancel_refuses_mainnet_before_signer_and_request() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let operation_id = TimelockOperationId::from_bytes([3u8; 32]);
        let mock = wiremock::MockServer::start().await;
        let uri = mock.uri();
        let dir = tempfile::tempdir().unwrap();
        let writer = audit_writer(&dir);
        let args = TimelockCancelArgs::builder()
            .intent_admission(crate::signing::intent_test_helpers::no_value_admission())
            .timelock_contract_strkey(ZERO_CONTRACT)
            .operation_id(&operation_id)
            .signer(&PanickingSigner)
            .primary_rpc_url(&uri)
            .secondary_rpc_url(&uri)
            .network_passphrase(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
            .audit_writer(&writer)
            .request_id("req-mainnet-cancel")
            .build();
        let err = cancel(args).await.unwrap_err();
        assert!(
            matches!(err, SaError::MainnetWriteForbidden),
            "expected the mainnet refusal, got {err:?}"
        );
        assert_eq!(err.wire_code(), "network.mainnet_write_forbidden");
        assert_no_requests(&mock).await;
    }

    #[tokio::test]
    async fn execute_refuses_mainnet_before_signer_and_request() {
        let mock = wiremock::MockServer::start().await;
        let uri = mock.uri();
        let dir = tempfile::tempdir().unwrap();
        let writer = audit_writer(&dir);
        let args = TimelockExecuteArgs::builder()
            .submission_recorder(&crate::signing::intent_test_helpers::NoLimitRecorder)
            .timelock_contract_strkey(ZERO_CONTRACT)
            .target_strkey(ZERO_CONTRACT)
            .function("upgrade")
            .salt([5u8; 32])
            .signer(&PanickingSigner)
            .primary_rpc_url(&uri)
            .secondary_rpc_url(&uri)
            .network_passphrase(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
            .audit_writer(&writer)
            .request_id("req-mainnet-execute")
            .build();
        let err = execute(args).await.unwrap_err();
        assert!(
            matches!(err, SaError::MainnetWriteForbidden),
            "expected the mainnet refusal, got {err:?}"
        );
        assert_eq!(err.wire_code(), "network.mainnet_write_forbidden");
        assert_no_requests(&mock).await;
    }

    fn other_submit_error() -> SaError {
        SaError::DeploymentFailed {
            phase: "submit",
            redacted_reason: "endpoint refused the bytes".to_owned(),
        }
    }

    #[test]
    fn schedule_submit_error_passes_the_mainnet_refusal_through() {
        let mapped = schedule_submit_error(SaError::MainnetWriteForbidden, "req-1");
        assert!(
            matches!(mapped, SaError::MainnetWriteForbidden),
            "the mainnet refusal must keep its variant, got {mapped:?}"
        );
        let wrapped = schedule_submit_error(other_submit_error(), "req-1");
        assert!(
            matches!(wrapped, SaError::TimelockScheduleFailed { ref request_id, .. } if request_id == "req-1"),
            "another error must still be wrapped, got {wrapped:?}"
        );
    }

    #[test]
    fn cancel_submit_error_passes_the_mainnet_refusal_through() {
        let mapped = cancel_submit_error(SaError::MainnetWriteForbidden, "req-2");
        assert!(
            matches!(mapped, SaError::MainnetWriteForbidden),
            "the mainnet refusal must keep its variant, got {mapped:?}"
        );
        let wrapped = cancel_submit_error(other_submit_error(), "req-2");
        assert!(
            matches!(wrapped, SaError::TimelockCancelFailed { ref request_id, .. } if request_id == "req-2"),
            "another error must still be wrapped, got {wrapped:?}"
        );
    }

    /// Answers as a testnet endpoint whose timelock panics with
    /// `InvalidOperationState` on every simulation, which is what the contract
    /// does for an operation that was never scheduled.
    struct NeverScheduled;

    impl wiremock::Respond for NeverScheduled {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            use stellar_agent_test_support::signed_envelope::{
                account_id_for_seed, get_network_result, ledger_entries_result_for,
            };

            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let result = match body["method"].as_str().unwrap() {
                "getNetwork" => {
                    get_network_result(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE)
                }
                "getLatestLedger" => serde_json::json!({
                    "id": "ab".repeat(32), "sequence": 1000, "protocolVersion": 27
                }),
                "getLedgerEntries" => {
                    ledger_entries_result_for(&[account_id_for_seed([0x51; 32]).as_str()])
                }
                "simulateTransaction" => serde_json::json!({
                    "error": "HostError: Error(Contract, #4002)", "latestLedger": 1000
                }),
                other => panic!("the fixture does not serve {other}"),
            };
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0", "id": body["id"], "result": result
            }))
        }
    }

    /// A cancel of an operation that was never scheduled is refused with the
    /// check, and neither end of the identifier reaches the returned error, its
    /// Debug form or any event.
    #[test]
    #[serial_test::serial]
    fn cancelling_a_never_scheduled_operation_states_the_check() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        use stellar_agent_test_support::rejected_value::{
            assert_no_marker, assert_no_marker_in_text,
        };

        let mut bytes = [0xab; 32];
        bytes[..4].copy_from_slice(&[0xc0, 0xff, 0xee, 0x42]);
        bytes[28..].copy_from_slice(&[0x1c, 0xed, 0x7e, 0xa5]);
        let operation_id = TimelockOperationId::from_bytes(bytes);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let writer = audit_writer(&dir);
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x51; 32]);
        let mut returned = None;
        let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
            returned = Some(runtime.block_on(async {
                let server = wiremock::MockServer::start().await;
                wiremock::Mock::given(wiremock::matchers::method("POST"))
                    .respond_with(NeverScheduled)
                    .mount(&server)
                    .await;
                let uri = server.uri();
                let secondary = stellar_agent_test_support::second_loopback_host(&uri);
                cancel(
                    TimelockCancelArgs::builder()
                        .intent_admission(crate::signing::intent_test_helpers::no_value_admission())
                        .timelock_contract_strkey(ZERO_CONTRACT)
                        .operation_id(&operation_id)
                        .signer(&signer)
                        .primary_rpc_url(&uri)
                        .secondary_rpc_url(&secondary)
                        .network_passphrase(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE)
                        .audit_writer(&writer)
                        .request_id("req-never-scheduled")
                        .build(),
                )
                .await
            }));
        });
        let error = returned.unwrap().unwrap_err();
        assert!(
            matches!(
                error,
                SaError::TimelockCancelFailed {
                    failure_reason: TimelockCancelFailureReason::InvalidOperationState,
                    ..
                }
            ),
            "{error:?}"
        );
        assert!(
            error
                .to_string()
                .ends_with("; operation_id must identify a pending scheduled operation"),
            "{error}"
        );
        for fragment in ["c0ffee42", "1ced7ea5"] {
            assert_no_marker(&error, fragment);
            assert_no_marker_in_text(&logs, fragment);
        }
    }

    #[test]
    fn execute_submit_error_passes_the_mainnet_refusal_through() {
        let mapped = execute_submit_error(SaError::MainnetWriteForbidden, "req-3");
        assert!(
            matches!(mapped, SaError::MainnetWriteForbidden),
            "the mainnet refusal must keep its variant, got {mapped:?}"
        );
        let wrapped = execute_submit_error(other_submit_error(), "req-3");
        assert!(
            matches!(wrapped, SaError::TimelockExecuteFailed { ref request_id, .. } if request_id == "req-3"),
            "another error must still be wrapped, got {wrapped:?}"
        );
    }

    /// A refusal of the timelock with `label`, whose text is the RPC 30.0.1
    /// host error and whose event carries `code`.
    fn described_refusal(label: &str, code: u32) -> TimelockSubmitFailure {
        use crate::managers::rules::event_reason_tests::{encode, error_topics, invoke_envelope};
        let envelope = invoke_envelope(
            &ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash([0x52; 32]))),
            vec![],
            vec![],
        );
        crate::managers::rules::simulation_refusal(
            crate::managers::rules::event_reason_tests::RPC30_ERROR,
            &encode(&[(Some([0x52; 32]), error_topics(code), ScVal::Void)]),
            &envelope,
            |class| SaError::DeploymentFailed {
                phase: "simulate",
                redacted_reason: format!("{label} simulation returned error: {class}"),
            },
        )
    }

    /// The rendering of the shown error of [`described_refusal`].
    fn shown_text(label: &str, code: u32) -> String {
        format!("{}", described_refusal(label, code).into_shown())
    }

    /// Asserts that `reason` is `expected` with exactly one OZ annotation.
    fn assert_one_annotation(reason: &str, expected: &str) {
        assert_eq!(reason, expected);
        assert_eq!(reason.matches("[OZ:").count(), 1, "{reason}");
    }

    /// The failure labels and wire codes come from the text error; the
    /// reason is the shown error's rendering, passed unchanged.
    #[test]
    fn timelock_labels_ignore_event_reasons() {
        let text_only = |label: &str| SaError::DeploymentFailed {
            phase: "simulate",
            redacted_reason: format!(
                "{label} simulation returned error: Error(Auth, InvalidAction)"
            ),
        };
        for code in [4004, 4002, 4005] {
            let schedule = schedule_submit_error(described_refusal("schedule", code), "req");
            assert_eq!(
                schedule.wire_code(),
                schedule_submit_error(text_only("schedule"), "req").wire_code()
            );
            match schedule {
                SaError::TimelockScheduleFailed {
                    failure_reason: TimelockScheduleFailureReason::SimulationFailed,
                    redacted_reason,
                    ..
                } => assert_one_annotation(&redacted_reason, &shown_text("schedule", code)),
                other => panic!("schedule keeps the simulation label, got {other:?}"),
            }
            let cancel = cancel_submit_error(described_refusal("cancel", code), "req");
            assert_eq!(
                cancel.wire_code(),
                cancel_submit_error(text_only("cancel"), "req").wire_code()
            );
            match cancel {
                SaError::TimelockCancelFailed {
                    failure_reason: TimelockCancelFailureReason::SimulationFailed,
                    redacted_reason,
                    ..
                } => assert_one_annotation(&redacted_reason, &shown_text("cancel", code)),
                other => panic!("cancel keeps the simulation label, got {other:?}"),
            }
            let execute = execute_submit_error(described_refusal("execute", code), "req");
            assert_eq!(
                execute.wire_code(),
                execute_submit_error(text_only("execute"), "req").wire_code()
            );
            match execute {
                SaError::TimelockExecuteFailed {
                    failure_reason: TimelockExecuteFailureReason::SimulationFailed,
                    redacted_reason,
                    ..
                } => assert_one_annotation(&redacted_reason, &shown_text("execute", code)),
                other => panic!("execute keeps the simulation label, got {other:?}"),
            }
        }

        let old = |code: u32| SaError::DeploymentFailed {
            phase: "simulate",
            redacted_reason: format!("simulation returned error: Error(Contract, #{code})"),
        };
        assert!(matches!(
            schedule_submit_error(old(4004), "req"),
            SaError::TimelockScheduleFailed {
                failure_reason: TimelockScheduleFailureReason::Unauthorized,
                ..
            }
        ));
        assert!(matches!(
            cancel_submit_error(old(4004), "req"),
            SaError::TimelockCancelFailed {
                failure_reason: TimelockCancelFailureReason::Unauthorized,
                ..
            }
        ));
        assert!(matches!(
            cancel_submit_error(old(4002), "req"),
            SaError::TimelockCancelFailed {
                failure_reason: TimelockCancelFailureReason::InvalidOperationState,
                ..
            }
        ));
        assert!(matches!(
            execute_submit_error(old(4002), "req"),
            SaError::TimelockExecuteFailed {
                failure_reason: TimelockExecuteFailureReason::InvalidOperationState,
                ..
            }
        ));
    }

    /// A checked hash endpoint that refuses with the RPC 30.0.1 host error and
    /// a timelock event carrying 4004 when `refuses`, and answers a hash
    /// otherwise.
    async fn hash_endpoint(refuses: bool) -> wiremock::MockServer {
        use crate::managers::rules::event_reason_tests::{
            RPC30_ERROR, encode, error_topics, refusal_result,
        };
        use stellar_agent_test_support::signed_envelope::get_network_result;
        use stellar_xdr::WriteXdr as _;
        let server = wiremock::MockServer::start().await;
        let refusal = refusal_result(
            RPC30_ERROR,
            &encode(&[(
                Some(
                    stellar_strkey::Contract::from_string(ZERO_CONTRACT)
                        .unwrap()
                        .0,
                ),
                error_topics(4004),
                ScVal::Void,
            )]),
        );
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(move |request: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let result = match body["method"].as_str().unwrap() {
                    "getNetwork" => {
                        get_network_result(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE)
                    }
                    "simulateTransaction" if refuses => refusal.clone(),
                    "simulateTransaction" => serde_json::json!({
                        "latestLedger": 1000,
                        "minResourceFee": "100",
                        "transactionData": stellar_xdr::SorobanTransactionData::default()
                            .to_xdr_base64(stellar_xdr::Limits::none())
                            .unwrap(),
                        "results": [{
                            "auth": [],
                            "xdr": ScVal::Bytes(vec![7; 32].try_into().unwrap())
                                .to_xdr_base64(stellar_xdr::Limits::none())
                                .unwrap(),
                        }],
                    }),
                    other => panic!("unexpected method {other}"),
                };
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": result,
                }))
            })
            .mount(&server)
            .await;
        server
    }

    /// Both `hash_operation` refusals show the timelock's event code and keep
    /// the fixed simulation label of each verb. An unreachable secondary is a
    /// witness refusal for the schedule verb and a simulation failure for the
    /// execute verb.
    #[tokio::test]
    async fn hash_operation_refusal_shows_the_event_code() {
        for verb in [TimelockVerb::Execute, TimelockVerb::Schedule] {
            for (primary_refuses, prefix) in [(true, "primary"), (false, "secondary")] {
                let primary = hash_endpoint(primary_refuses).await;
                let secondary = hash_endpoint(!primary_refuses).await;
                let result = simulate_hash_operation(
                    ZERO_CONTRACT,
                    &upgrade_operation(),
                    &primary.uri(),
                    &stellar_agent_test_support::second_loopback_host(&secondary.uri()),
                    stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                    "hash-refusal",
                    verb,
                )
                .await;
                let redacted_reason = match (verb, result) {
                    (
                        TimelockVerb::Execute,
                        Err(SaError::TimelockExecuteFailed {
                            failure_reason: TimelockExecuteFailureReason::SimulationFailed,
                            redacted_reason,
                            ..
                        }),
                    )
                    | (
                        TimelockVerb::Schedule,
                        Err(SaError::TimelockScheduleFailed {
                            failure_reason: TimelockScheduleFailureReason::SimulationFailed,
                            redacted_reason,
                            ..
                        }),
                    ) => redacted_reason,
                    (verb, other) => {
                        panic!("{verb:?} {prefix}: expected the simulation refusal, got {other:?}")
                    }
                };
                assert_eq!(
                    redacted_reason,
                    format!("{prefix} simulation error: Error(Contract, #4004) [OZ:Unauthorized]")
                );
            }
            let primary = hash_endpoint(false).await;
            let result = simulate_hash_operation(
                ZERO_CONTRACT,
                &upgrade_operation(),
                &primary.uri(),
                "http://127.0.0.2:1",
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                "hash-unreachable",
                verb,
            )
            .await;
            match (verb, result) {
                (
                    TimelockVerb::Schedule,
                    Err(SaError::LedgerWitnessUnavailable {
                        reason: "operation hash endpoint identity is unavailable",
                    }),
                ) => {}
                (
                    TimelockVerb::Execute,
                    Err(SaError::TimelockExecuteFailed {
                        failure_reason: TimelockExecuteFailureReason::SimulationFailed,
                        redacted_reason,
                        ..
                    }),
                ) => assert_eq!(
                    redacted_reason,
                    "operation hash endpoint identity is unavailable"
                ),
                (verb, other) => panic!("{verb:?}: unreachable secondary, got {other:?}"),
            }
        }
    }
}
