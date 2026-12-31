//! Recovery of submissions whose outcome is unknown, from two independent
//! endpoints.
//!
//! One bounded call reads the primary endpoint and the oracle. It decides only what
//! both prove: an outcome, a non-inclusion, or the release of a source sequence or a
//! native obligation. An answer of one endpoint decides nothing. Leases, stops and the
//! promotion of an attempt that a crash left in `Sending` need no such proof.
//!
//! An attempt reserves a lease before its transaction is read, so concurrent calls do
//! not repeat its work.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};
use stellar_agent_core::audit_log::AuditWriter;
use stellar_agent_core::error::{SubmissionError, WalletError};
use stellar_agent_core::policy::state_lock::WindowStoreLock;
use stellar_agent_core::profile::receipt::SequenceReleases;
use stellar_agent_core::profile::schema::Profile;
use stellar_rpc_client::{GetLedgersResponse, LedgerStart};
use tokio::time::Instant;

use super::notices::CommittedBatch;
use super::operations::{
    AgreedOutcome, EvidenceAnswer, EvidenceEndpoint, EvidenceInput, EvidenceRowInput,
    ExposureIdentity, NotIncludedProof, ObligationKind, OperationId, OperationRecorder,
    OperationStatus, RecoveryAttempt, RecoveryUpdate, ReleaseObligation, SequenceReleaseInput,
    WindowObservation,
};
use super::recovery_run::{
    MAX_AUTOMATIC_RECOVERY_RUNS, RECOVERY_RUN_VERSION_BASE, RECOVERY_RUN_VERSION_SCAN,
    RecoveryClass, RecoveryRole, RecoveryRunMethod, RecoveryRunPhase, RecoveryRunState,
    RecoveryRunView, RecoveryStage, RecoveryStop, RecoveryStopReason, WireRecoveryRun,
    classify_recovery_stop, explicit_retry_eligible, explicit_retry_keeps_scan,
    explicit_retry_refused, normalize_recovery_run, recovery_configuration_digest,
    recovery_deadline, recovery_expiry, recovery_exposure_digest, recovery_retry_time,
    recovery_runnable,
};
use super::recovery_scan::{self, RecoveryScan};
use super::{PersistedWindowStore, WindowStoreError};
use crate::operational::OperationalReport;
use crate::{ReadOracle, StellarRpcClient};
use stellar_agent_core::profile::ProtectionRequirements;

mod report;
pub use report::{
    RecoveryAction, RecoveryInclusion, RecoveryRefusal, RecoveryResult, RecoverySubjectResult,
};

/// The attempt requests of one call: four timed attempts at
/// [`TIMED_ATTEMPT_REQUESTS`] each.
const ATTEMPT_REQUESTS: usize = 24;
/// The requests of a timed attempt: two transaction, two ledger and two account
/// reads. A history scan may go on to the whole call's allowance.
const TIMED_ATTEMPT_REQUESTS: usize = 6;
/// The requests of an untimed attempt: two transaction reads.
const UNTIMED_ATTEMPT_REQUESTS: usize = 2;
/// One identity and one health request for each endpoint.
const SHARED_REQUESTS: usize = 4;
const PASS_DURATION: Duration =
    Duration::from_millis(super::recovery_run::RECOVERY_LEASE_DURATION_MS);
/// The longest age of an endpoint's health observation when an attempt or a release
/// starts.
pub(crate) const OBSERVATION_AGE: Duration = Duration::from_secs(5);
/// Ledgers one `getLedgers` request asks for: recovery decides on one exact
/// ledger, and a larger page only grows the response toward its size limit.
const PAGE_SIZE: usize = 1;
/// HTTP 429 Too Many Requests (RFC 6585 section 4).
const HTTP_TOO_MANY_REQUESTS: u16 = 429;
/// HTTP 503 Service Unavailable (RFC 9110 section 15.6.4).
const HTTP_SERVICE_UNAVAILABLE: u16 = 503;
/// The JSON-RPC server error code providers use for a rate limit.
const RPC_RATE_LIMIT_CODE: i32 = -32001;

/// The code of a pass that lacks an answer it needs to decide. The refusal of
/// [`RecoveryError::NeedsEvidence`] and the one inside a report share it, so
/// callers match one code.
const NEEDS_EVIDENCE_CODE: &str = "recovery.needs_evidence";

/// The caller that runs a recovery pass, as the audit row of a checked
/// subject names it. A closed set, so no request text reaches that row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverySurface {
    /// The CLI `tx status` verb.
    CliStatus,
    /// The MCP `stellar_transaction_status` tool.
    McpStatus,
    /// The reconciliation pass before a value call.
    Dispatch,
}

impl RecoverySurface {
    #[must_use]
    pub(super) fn audit_name(self) -> &'static str {
        match self {
            Self::CliStatus => "tx status",
            Self::McpStatus => "stellar_transaction_status",
            Self::Dispatch => "reconcile_dispatch",
        }
    }
}

/// Why recovery lacks evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum RecoveryReason {
    /// No recovery run has supplied evidence.
    RecoveryRequired,
    /// A live lease owns the work.
    Running,
    /// Every automatic reservation is spent.
    RetriesExhausted,
    /// The envelope has not expired.
    AwaitingExpiry,
    /// The envelope has no time bound, so only its inclusion can settle it.
    Untimed,
    /// The clock precedes the stored run.
    ClockRegression,
    /// The authenticated run cannot be interpreted.
    RecordUnusable,
    /// A previous lease expired unfinished.
    Interrupted,
    /// Recovery needs an oracle endpoint, or an endpoint serves another network or an
    /// unsupported protocol.
    ConfigurationRequired,
    /// A response exceeds the 10 MiB transport limit.
    ResponseTooLarge,
    /// The endpoint rejects work because it is overloaded.
    RateLimited,
    /// The transport cannot deliver the response.
    Transport,
    /// The response omits a required field or has an invalid shape.
    MissingField,
    /// The endpoint or observation is too old for this pass.
    Lagging,
    /// The absolute pass deadline expires.
    Deadline,
    /// The request allowance is exhausted.
    RequestBudget,
    /// The account response cannot support recovery.
    AccountUnavailable,
    /// Only a complete history of the validity interval can decide the attempt.
    CoverageRequired,
    /// An unread ledger is no longer retained.
    HistoryLost,
    /// The exposure has no authenticated starting ledger.
    MissingProvenance,
    /// Paired ledger close times differ.
    Disagreement,
}

/// An endpoint role from the configured recovery pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum RecoveryEndpoint {
    /// The submission endpoint.
    Primary,
    /// The independent oracle.
    Oracle,
}

/// A recovery RPC method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum RecoveryMethod {
    /// Network and protocol identity.
    GetNetwork,
    /// Compact endpoint readiness.
    GetHealth,
    /// Transaction lookup by hash.
    GetTransaction,
    /// Ledger close-time evidence.
    GetLedgers,
    /// Source account evidence.
    GetLedgerEntries,
}

/// The first observation a call could not obtain. It carries no endpoint URL or
/// provider text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RecoveryFailure {
    /// The typed cause.
    pub reason: RecoveryReason,
    /// The configured endpoint role.
    pub(crate) endpoint: RecoveryEndpoint,
    /// The method whose evidence is missing.
    pub(crate) method: RecoveryMethod,
    /// The requested ledger when the method names one.
    pub(crate) ledger: Option<u32>,
}

fn rpc_failure(error: &stellar_rpc_client::Error) -> RecoveryReason {
    use jsonrpsee_core::{ClientError, http_helpers::HttpError};
    use jsonrpsee_http_client::transport::Error as HttpTransportError;
    match error {
        stellar_rpc_client::Error::JsonRpc(ClientError::Transport(error)) => {
            match error.downcast_ref::<HttpTransportError>() {
                Some(HttpTransportError::Http(HttpError::TooLarge)) => {
                    RecoveryReason::ResponseTooLarge
                }
                Some(HttpTransportError::Http(HttpError::Stream(error)))
                    if crate::retry::stream_is_length_limit(error.as_ref()) =>
                {
                    RecoveryReason::ResponseTooLarge
                }
                Some(HttpTransportError::Rejected {
                    status_code: HTTP_TOO_MANY_REQUESTS | HTTP_SERVICE_UNAVAILABLE,
                }) => RecoveryReason::RateLimited,
                _ => RecoveryReason::Transport,
            }
        }
        stellar_rpc_client::Error::JsonRpc(ClientError::Call(error))
            if error.code() == RPC_RATE_LIMIT_CODE =>
        {
            RecoveryReason::RateLimited
        }
        stellar_rpc_client::Error::JsonRpc(ClientError::ParseError(_)) => {
            RecoveryReason::MissingField
        }
        stellar_rpc_client::Error::JsonRpc(ClientError::RequestTimeout) => RecoveryReason::Deadline,
        _ => RecoveryReason::Transport,
    }
}

fn read_failure(error: &crate::client::RecoveryReadError) -> RecoveryReason {
    use crate::client::RecoveryReadError;
    use stellar_agent_core::error::ProtocolError;
    match error {
        RecoveryReadError::Rpc(error) => rpc_failure(error),
        RecoveryReadError::Shape => RecoveryReason::MissingField,
        RecoveryReadError::Validation(WalletError::Protocol(ProtocolError::XdrCodecFailed {
            ..
        })) => RecoveryReason::MissingField,
        RecoveryReadError::Validation(_) => RecoveryReason::AccountUnavailable,
    }
}

/// The primary endpoint and the independent recovery oracle.
///
/// The pair checks the network and protocol of both, not their hosts. The caller
/// passes clients whose hosts `verify_enablement` verified for the protected
/// profile in the same process.
pub struct EndpointPair<'a> {
    primary: &'a StellarRpcClient,
    oracle: Option<&'a StellarRpcClient>,
}

impl std::fmt::Debug for EndpointPair<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointPair")
            .field("oracle_configured", &self.oracle.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a> EndpointPair<'a> {
    /// Pairs the primary client with the oracle client the caller builds through
    /// [`crate::NetworkContext::oracle_client`]. It sends no request.
    #[must_use]
    pub fn from_clients(
        primary: &'a StellarRpcClient,
        oracle: Option<&'a StellarRpcClient>,
    ) -> Self {
        Self { primary, oracle }
    }

    async fn verify(
        &self,
        requirements: ProtectionRequirements,
        budget: &mut Budget,
    ) -> Result<&'a StellarRpcClient, IdentityFailure> {
        let oracle = self.oracle.ok_or_else(|| {
            budget.context(RecoveryEndpoint::Oracle, RecoveryMethod::GetNetwork, None);
            budget.failed(RecoveryReason::ConfigurationRequired);
            IdentityFailure::Read
        })?;
        budget.context(RecoveryEndpoint::Primary, RecoveryMethod::GetNetwork, None);
        budget
            .identity(self.primary.recovery_identity_for(requirements))
            .await?;
        budget.context(RecoveryEndpoint::Oracle, RecoveryMethod::GetNetwork, None);
        budget
            .identity(ReadOracle::verify_once(
                oracle,
                requirements,
                budget.deadline,
            ))
            .await?;
        Ok(oracle)
    }
}

/// Why recovery ended without all requested evidence. Progress committed before it
/// stands.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RecoveryError {
    /// Acquiring the audit writer refuses.
    #[error(transparent)]
    Writer(WalletError),
    /// The window store refuses the snapshot or a commit.
    #[error(transparent)]
    Store(#[from] WindowStoreError),
    /// An endpoint reports another network or an unsupported protocol.
    #[error(transparent)]
    EndpointIdentity(WalletError),
    /// A bounded read cannot obtain required evidence.
    #[error("recovery needs evidence: {0:?}")]
    NeedsEvidence(RecoveryFailure),
    /// A refusal with what the call knew when it ended.
    #[error("{source}{}", context_suffix(.detail))]
    Context {
        /// The refusal whose stable code remains authoritative.
        #[source]
        source: Box<RecoveryError>,
        /// Verified progress, or a report of receipt repairs. Empty when the context
        /// only attaches `report`.
        detail: String,
        /// The authenticated results read after the refusal.
        report: Option<Box<RecoveryReport>>,
    },
}

impl RecoveryError {
    /// The stable error code of the refusal.
    #[must_use]
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Store(error) => error.submission_code(),
            Self::EndpointIdentity(error) | Self::Writer(error) => error.code(),
            Self::NeedsEvidence(_) => NEEDS_EVIDENCE_CODE,
            Self::Context { source, .. } => source.code(),
        }
    }

    pub(crate) fn with_context(self, detail: String) -> Self {
        Self::Context {
            source: Box::new(self),
            detail,
            report: None,
        }
    }

    /// The results carried with a refusal, when the state remained readable.
    #[must_use]
    pub(crate) fn report(&self) -> Option<&RecoveryReport> {
        match self {
            Self::Context { report, source, .. } => report.as_deref().or_else(|| source.report()),
            _ => None,
        }
    }

    fn with_report(self, value: RecoveryReport) -> Self {
        match self {
            Self::Context { source, detail, .. } => Self::Context {
                source,
                detail,
                report: Some(Box::new(value)),
            },
            source => Self::Context {
                source: Box::new(source),
                detail: String::new(),
                report: Some(Box::new(value)),
            },
        }
    }
}

fn context_suffix(detail: &str) -> String {
    if detail.is_empty() {
        String::new()
    } else {
        format!("; {detail}")
    }
}

#[derive(Debug)]
enum IdentityFailure {
    /// A read failure; the budget records its cause.
    Read,
    Refused(WalletError),
}

/// Whether an identity answer names another network or an unsupported protocol. Any
/// other failure can clear, so a later pass tries again.
fn identity_refusal(error: &WalletError) -> bool {
    use stellar_agent_core::error::{NetworkError, WitnessUnavailableReason};
    matches!(
        error,
        WalletError::Network(
            NetworkError::EndpointNetworkMismatch { .. }
                | NetworkError::MainnetWriteForbidden
                | NetworkError::UnsupportedProtocolVersion { .. }
                | NetworkError::WitnessUnavailable {
                    reason: WitnessUnavailableReason::IdentityNetworkMismatch { .. }
                        | WitnessUnavailableReason::IdentityProtocolUnsupported { .. }
                }
        )
    )
}

/// The requests one call issued.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoveryRequests {
    /// Requests for attempt history, accounts and outcomes.
    pub attempt: usize,
    /// Identity and readiness requests shared across attempts, at most four.
    pub shared: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadFailure {
    Pending,
    Failed(RecoveryReason),
    Deadline,
}

struct Budget {
    used: RecoveryRequests,
    deadline: Instant,
    context: (RecoveryEndpoint, RecoveryMethod, Option<u32>),
    failure: Option<RecoveryFailure>,
    attempt_limit: usize,
    completed: usize,
}

impl Budget {
    fn new() -> Self {
        Self {
            used: RecoveryRequests::default(),
            deadline: Instant::now() + PASS_DURATION,
            context: (RecoveryEndpoint::Primary, RecoveryMethod::GetNetwork, None),
            failure: None,
            attempt_limit: ATTEMPT_REQUESTS,
            completed: 0,
        }
    }

    fn context(&mut self, endpoint: RecoveryEndpoint, method: RecoveryMethod, ledger: Option<u32>) {
        self.context = (endpoint, method, ledger);
    }

    fn failed(&mut self, reason: RecoveryReason) {
        self.failure.get_or_insert(RecoveryFailure {
            reason,
            endpoint: self.context.0,
            method: self.context.1,
            ledger: self.context.2,
        });
    }

    /// Charges one request before it is sent, so a failed or timed-out request counts
    /// too.
    fn charge(&mut self, shared: bool) -> Result<(), ReadFailure> {
        if Instant::now() >= self.deadline {
            self.failed(RecoveryReason::Deadline);
            return Err(ReadFailure::Deadline);
        }
        let (used, capacity) = if shared {
            (&mut self.used.shared, SHARED_REQUESTS)
        } else {
            (
                &mut self.used.attempt,
                self.attempt_limit.min(ATTEMPT_REQUESTS),
            )
        };
        if *used >= capacity {
            self.failed(RecoveryReason::RequestBudget);
            return Err(ReadFailure::Pending);
        }
        *used += 1;
        Ok(())
    }

    async fn read<T, E: Into<crate::client::RecoveryReadError>>(
        &mut self,
        shared: bool,
        request: impl Future<Output = Result<T, E>>,
    ) -> Result<T, ReadFailure> {
        self.charge(shared)?;
        match tokio::time::timeout_at(self.deadline, request).await {
            Err(_) => {
                self.failed(RecoveryReason::Deadline);
                Err(ReadFailure::Deadline)
            }
            Ok(Err(error)) => {
                let reason = read_failure(&error.into());
                self.failed(reason);
                Err(ReadFailure::Failed(reason))
            }
            Ok(Ok(value)) => Ok(value),
        }
    }

    async fn identity<T>(
        &mut self,
        request: impl Future<Output = Result<T, crate::client::RecoveryReadError>>,
    ) -> Result<T, IdentityFailure> {
        self.charge(true).map_err(|_| IdentityFailure::Read)?;
        match tokio::time::timeout_at(self.deadline, request).await {
            Err(_) => {
                self.failed(RecoveryReason::Deadline);
                Err(IdentityFailure::Read)
            }
            Ok(Ok(value)) => Ok(value),
            Ok(Err(crate::client::RecoveryReadError::Validation(error)))
                if identity_refusal(&error) =>
            {
                self.failed(RecoveryReason::ConfigurationRequired);
                Err(IdentityFailure::Refused(error))
            }
            Ok(Err(error)) => {
                self.failed(read_failure(&error));
                Err(IdentityFailure::Read)
            }
        }
    }
}

/// One endpoint's ledger answer. An absent value is `None`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
struct LedgerAnswer {
    /// The ledger that supplies the expiry observation.
    expiry_ledger: Option<u32>,
    /// Its close time in Unix seconds.
    close_time: Option<u64>,
    /// The endpoint's latest ledger.
    latest_ledger: Option<u32>,
}

impl LedgerAnswer {
    fn row(self, endpoint: EvidenceEndpoint, digest: [u8; 32]) -> Option<EvidenceRowInput> {
        Some(EvidenceRowInput {
            endpoint,
            observed_ledger: self.latest_ledger?,
            answer: EvidenceAnswer::Ledger {
                expiry_ledger: self.expiry_ledger?,
                close_time: self.close_time?,
                latest_ledger: self.latest_ledger?,
            },
            digest,
        })
    }
}

fn answer_digest(answers: &[LedgerAnswer; 2]) -> Result<[u8; 32], WindowStoreError> {
    ordered_digest(answers)
}

/// The SHA-256 of the ordered `[primary, oracle]` JSON bytes.
fn ordered_digest<T: Serialize>(answers: &[T; 2]) -> Result<[u8; 32], WindowStoreError> {
    serde_json::to_vec(answers)
        .map(|bytes| Sha256::digest(bytes).into())
        .map_err(|_| WindowStoreError::Invalid {
            detail: "recovery evidence cannot be serialized".to_owned(),
        })
}

/// The detail of an answer whose deciding field is absent.
const MISSING_FIELD: &str = "missing_field";

/// The detail of a creation time that is negative or does not parse.
const INVALID_TIME: &str = "invalid_time";

/// Reads a raw `createdAt` value as Unix seconds. An absent value is `None`.
///
/// # Errors
///
/// [`INVALID_TIME`] for a present value that is neither a non-negative JSON
/// integer nor a string of decimal digits that fits a `u64`.
fn canonical_time(raw: Option<&serde_json::Value>) -> Result<Option<u64>, &'static str> {
    match raw {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(number)) => number.as_u64().map(Some).ok_or(INVALID_TIME),
        Some(serde_json::Value::String(text))
            if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) =>
        {
            text.parse::<u64>().map(Some).map_err(|_| INVALID_TIME)
        }
        Some(_) => Err(INVALID_TIME),
    }
}

/// One endpoint's transaction answer. The evidence digest covers its serialized
/// form, so the field order is fixed.
///
/// Text fields keep the endpoint's text byte for byte. An invalid creation time
/// serializes as `null` and sets [`Self::time_defect`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(super) struct OutcomeAnswer {
    /// The status text.
    pub(super) status: Option<String>,
    /// The including ledger.
    pub(super) ledger: Option<u32>,
    /// The canonical creation time in Unix seconds.
    pub(super) created_at: Option<u64>,
    /// The transaction hash text.
    pub(super) tx_hash: Option<String>,
    /// The envelope XDR text.
    pub(super) envelope_xdr: Option<String>,
    /// The result XDR text.
    pub(super) result_xdr: Option<String>,
    /// The endpoint's latest ledger.
    pub(super) latest_ledger: Option<u32>,
    /// The endpoint's oldest retained ledger.
    pub(super) oldest_ledger: Option<u32>,
    /// `invalid_time` when the raw creation time is present and invalid.
    #[serde(skip)]
    pub(super) time_defect: Option<&'static str>,
}

impl OutcomeAnswer {
    #[must_use]
    fn from_observed(observed: &crate::ObservedTransaction) -> Self {
        let (created_at, time_defect) = match canonical_time(observed.created_at.as_ref()) {
            Ok(time) => (time, None),
            Err(defect) => (None, Some(defect)),
        };
        Self {
            status: observed.status.clone(),
            ledger: observed.ledger,
            created_at,
            tx_hash: observed.tx_hash.clone(),
            envelope_xdr: observed.envelope_xdr.clone(),
            result_xdr: observed.result_xdr.clone(),
            latest_ledger: observed.latest_ledger,
            oldest_ledger: observed.oldest_ledger,
            time_defect,
        }
    }

    /// The first defect that keeps the answer from deciding.
    #[must_use]
    fn defect(&self) -> Option<&'static str> {
        if let Some(defect) = self.time_defect {
            return Some(defect);
        }
        let coverage = self.latest_ledger.is_some() && self.oldest_ledger.is_some();
        let complete = match self.status.as_deref() {
            None => false,
            Some("SUCCESS" | "FAILED") => {
                coverage
                    && self.ledger.is_some()
                    && self.created_at.is_some()
                    && self.tx_hash.is_some()
                    && self.envelope_xdr.is_some()
                    && self.result_xdr.is_some()
            }
            Some(_) => coverage,
        };
        (!complete).then_some(MISSING_FIELD)
    }

    /// The stored evidence row, with XDR texts replaced by their SHA-256 digests. It is
    /// observed at the answer's latest ledger, otherwise at `fallback`, the endpoint's
    /// health observation. Without either there is no row.
    #[must_use]
    pub(super) fn row(
        &self,
        endpoint: EvidenceEndpoint,
        digest: [u8; 32],
        fallback: Option<u32>,
    ) -> Option<EvidenceRowInput> {
        let xdr_digest =
            |text: &Option<String>| text.as_deref().map(|xdr| Sha256::digest(xdr).into());
        Some(EvidenceRowInput {
            endpoint,
            observed_ledger: self.latest_ledger.or(fallback)?,
            answer: EvidenceAnswer::Outcome {
                status: self.status.clone(),
                ledger: self.ledger,
                created_at: self.created_at,
                tx_hash: self.tx_hash.clone(),
                envelope_xdr: xdr_digest(&self.envelope_xdr),
                result_xdr: xdr_digest(&self.result_xdr),
                latest_ledger: self.latest_ledger,
                oldest_ledger: self.oldest_ledger,
            },
            digest,
        })
    }
}

/// One endpoint's account answer. The evidence digest covers its serialized form,
/// so the field order is fixed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub(super) struct AccountAnswer {
    /// The account's sequence.
    pub(super) sequence: Option<i64>,
    /// The endpoint's latest ledger.
    pub(super) latest_ledger: Option<u32>,
}

impl AccountAnswer {
    /// The stored evidence row, observed like [`OutcomeAnswer::row`].
    #[must_use]
    pub(super) fn row(
        self,
        endpoint: EvidenceEndpoint,
        digest: [u8; 32],
        fallback: Option<u32>,
    ) -> Option<EvidenceRowInput> {
        Some(EvidenceRowInput {
            endpoint,
            observed_ledger: self.latest_ledger.or(fallback)?,
            answer: EvidenceAnswer::Account {
                sequence: self.sequence,
                latest_ledger: self.latest_ledger,
            },
            digest,
        })
    }
}

fn outcome_digest(answers: &[OutcomeAnswer; 2]) -> Result<[u8; 32], WindowStoreError> {
    ordered_digest(answers)
}

fn account_digest(answers: &[AccountAnswer; 2]) -> Result<[u8; 32], WindowStoreError> {
    ordered_digest(answers)
}

struct SharedObservation {
    report: OperationalReport,
    /// The latest close time in Unix milliseconds.
    close_ms: u64,
    oldest: u32,
    read_at: Instant,
}

impl SharedObservation {
    fn stale(&self) -> bool {
        self.read_at.elapsed() > OBSERVATION_AGE
    }

    fn window(&self, now_ms: u64) -> WindowObservation {
        WindowObservation {
            ledger: self.report.latest_ledger,
            close_time_floor_ms: self.close_ms,
            observed_at_ms: now_ms,
        }
    }

    /// What both endpoints prove: the smaller latest ledger and the smaller close
    /// time.
    fn paired(&self, other: &Self, now_ms: u64) -> WindowObservation {
        WindowObservation {
            ledger: self.report.latest_ledger.min(other.report.latest_ledger),
            close_time_floor_ms: self.close_ms.min(other.close_ms),
            observed_at_ms: now_ms,
        }
    }
}

async fn shared_observation(
    client: &StellarRpcClient,
    budget: &mut Budget,
    now_ms: u64,
) -> Result<SharedObservation, ReadFailure> {
    let read_at = Instant::now();
    budget.context(budget.context.0, RecoveryMethod::GetHealth, None);
    let observed = budget.read(true, client.recovery_health()).await?;
    let Some(close_ms) = observed.latest_close.checked_mul(1_000) else {
        budget.failed(RecoveryReason::MissingField);
        return Err(ReadFailure::Pending);
    };
    let report =
        OperationalReport::from_health_observation(&observed, now_ms / 1_000).map_err(|_| {
            budget.failed(RecoveryReason::Lagging);
            ReadFailure::Pending
        })?;
    Ok(SharedObservation {
        oldest: observed.health.oldest_ledger,
        close_ms,
        report,
        read_at,
    })
}

#[derive(Debug)]
struct Scan {
    answer: LedgerAnswer,
    upper: Option<u32>,
    entries: Vec<(u32, u64)>,
}

fn scan_page(page: &GetLedgersResponse, cursor: u32, max_time: u64) -> Option<Scan> {
    let close = recovery_scan::ledger(page, cursor, cursor).ok()?;
    Some(Scan {
        answer: LedgerAnswer {
            expiry_ledger: Some(cursor),
            close_time: Some(close),
            latest_ledger: Some(page.latest_ledger),
        },
        upper: (max_time > 0 && close > max_time).then_some(cursor),
        entries: vec![(cursor, close)],
    })
}

async fn history(
    client: &StellarRpcClient,
    shared: &SharedObservation,
    budget: &mut Budget,
    attempt: &RecoveryAttempt,
    primary: bool,
    target: u32,
) -> Result<Option<Scan>, ReadFailure> {
    let ExposureIdentity::Classic { max_time, .. } = attempt.exposure else {
        return Ok(None);
    };
    history_for_bound(client, shared, budget, max_time, primary, target).await
}

async fn history_for_bound(
    client: &StellarRpcClient,
    shared: &SharedObservation,
    budget: &mut Budget,
    max_time: u64,
    primary: bool,
    target: u32,
) -> Result<Option<Scan>, ReadFailure> {
    budget.context(
        if primary {
            RecoveryEndpoint::Primary
        } else {
            RecoveryEndpoint::Oracle
        },
        RecoveryMethod::GetLedgers,
        Some(target),
    );
    // The target lies near the tip, so an endpoint that no longer retains it cannot
    // serve the pair.
    let retention = RecoveryReason::Lagging;
    if target < shared.oldest {
        budget.failed(retention);
        return Err(ReadFailure::Failed(retention));
    }
    let page = budget
        .read(
            false,
            client
                .inner
                .get_ledgers(LedgerStart::Ledger(target), Some(PAGE_SIZE), None),
        )
        .await;
    let page = match page {
        Err(ReadFailure::Failed(RecoveryReason::MissingField)) => {
            return Ok(None);
        }
        other => other?,
    };
    if target < page.oldest_ledger {
        budget.failed(retention);
        return Err(ReadFailure::Failed(retention));
    }
    let scan = scan_page(&page, target, max_time);
    if scan.is_none() {
        budget.failed(RecoveryReason::MissingField);
    }
    Ok(scan)
}

async fn scan_history(
    clients: [&StellarRpcClient; 2],
    shared: [(&SharedObservation, u32); 2],
    range: (Option<u32>, SequenceReleaseInput, u64),
    exposure: &str,
    configuration: &str,
    progress: &mut Option<RecoveryScan>,
    budget: &mut Budget,
) {
    budget.context(RecoveryEndpoint::Primary, RecoveryMethod::GetLedgers, None);
    let (start, release, max_time) = range;
    let Some(start) = start else {
        budget.failed(RecoveryReason::MissingProvenance);
        return;
    };
    if start > release.primary_ledger {
        budget.failed(RecoveryReason::MissingField);
        return;
    }
    if progress
        .as_ref()
        .is_some_and(|scan| scan.configuration != configuration)
    {
        *progress = None;
    }
    let scan = progress
        .get_or_insert_with(|| RecoveryScan::new(configuration.to_owned(), exposure, start));
    let mut tips =
        shared.map(|(s, tip)| s.report.latest_ledger.max(tip).max(release.primary_ledger));
    while scan.end.is_none() && scan.next_unread <= release.primary_ledger {
        let mut closes = [0; 2];
        for (index, client) in clients.into_iter().enumerate() {
            budget.context(
                if index == 0 {
                    RecoveryEndpoint::Primary
                } else {
                    RecoveryEndpoint::Oracle
                },
                RecoveryMethod::GetLedgers,
                Some(scan.next_unread),
            );
            if shared[index].0.oldest > scan.next_unread {
                budget.failed(RecoveryReason::HistoryLost);
                return;
            }
            let Ok(page) = budget
                .read(
                    false,
                    client.inner.get_ledgers(
                        LedgerStart::Ledger(scan.next_unread),
                        Some(PAGE_SIZE),
                        None,
                    ),
                )
                .await
            else {
                return;
            };
            match recovery_scan::ledger(&page, scan.next_unread, tips[index]) {
                Ok(close) => closes[index] = close,
                Err(reason) => {
                    budget.failed(match reason {
                        RecoveryStopReason::HistoryLost => RecoveryReason::HistoryLost,
                        RecoveryStopReason::Lagging => RecoveryReason::Lagging,
                        _ => RecoveryReason::MissingField,
                    });
                    return;
                }
            }
            tips[index] = page.latest_ledger;
        }
        if scan.next_unread == release.primary_ledger && closes[0] <= max_time {
            budget.failed(RecoveryReason::Disagreement);
            return;
        }
        if let Err(reason) = scan.accept(closes, max_time) {
            budget.failed(if reason == RecoveryStopReason::Disagreement {
                RecoveryReason::Disagreement
            } else {
                RecoveryReason::MissingField
            });
            return;
        }
    }
}

fn pending(attempt: &RecoveryAttempt, now_ms: u64, class: &str, detail: &str) -> EvidenceInput {
    EvidenceInput {
        recovery: Some(RecoveryUpdate {
            last_pass_at_ms: Some(now_ms),
            last_outcome: Some(class.to_owned()),
            diagnostic: Some(detail.to_owned()),
            ..attempt.recovery.clone()
        }),
        ..EvidenceInput::default()
    }
}

fn evaluate(
    attempt: &RecoveryAttempt,
    primary: Option<&Scan>,
    oracle: Option<&Scan>,
    now_ms: u64,
    detail: &str,
) -> Result<EvidenceInput, WindowStoreError> {
    let mut input = pending(attempt, now_ms, "evidence_pending", detail);
    let mut update = input.recovery.take().unwrap_or_default();
    update.history_incomplete |= attempt.pre_exposure_ledger.is_none();
    let mut answers = [
        primary.map_or_default(|scan| scan.answer),
        oracle.map_or_default(|scan| scan.answer),
    ];
    if let (Some(primary), Some(oracle)) = (primary, oracle) {
        if let Some((ledger, left, right)) = close_time_mismatch(primary, oracle) {
            answers[0].expiry_ledger = Some(ledger);
            answers[0].close_time = Some(left);
            answers[1].expiry_ledger = Some(ledger);
            answers[1].close_time = Some(right);
            update.disagreements = update.disagreements.saturating_add(1);
            update.last_outcome = Some("disagreement".to_owned());
            update.diagnostic = Some("close_time_mismatch".to_owned());
        } else if let Some(release) = sequence_from_scans(primary, oracle) {
            input.sequence_released = Some(release);
            update.disagreements = 0;
            update.last_outcome = Some("concurring".to_owned());
            update.diagnostic = None;
        }
    }
    let digest = answer_digest(&answers)?;
    input.rows = [
        answers[0].row(EvidenceEndpoint::Primary, digest),
        answers[1].row(EvidenceEndpoint::Witness, digest),
    ]
    .into_iter()
    .flatten()
    .collect();
    input.recovery = Some(update);
    Ok(input)
}

/// The first ledger both scans read with different close times, as
/// `(ledger, primary close, oracle close)` in Unix seconds.
fn close_time_mismatch(primary: &Scan, oracle: &Scan) -> Option<(u32, u64, u64)> {
    primary.entries.iter().find_map(|&(ledger, close)| {
        oracle
            .entries
            .iter()
            .find(|entry| entry.0 == ledger && entry.1 != close)
            .map(|entry| (ledger, close, entry.1))
    })
}

/// The sequence release when both endpoints report the same ledger with the same
/// close time after `max_time`. It confirms no outcome.
fn sequence_from_scans(primary: &Scan, oracle: &Scan) -> Option<SequenceReleaseInput> {
    let (Some(left), Some(right), Some(left_close), Some(right_close)) = (
        primary.upper,
        oracle.upper,
        primary.answer.close_time,
        oracle.answer.close_time,
    ) else {
        return None;
    };
    (left == right && left_close == right_close).then_some(SequenceReleaseInput {
        primary_ledger: left,
        witness_ledger: right,
        min_close_time_ms: left_close.checked_mul(1000)?,
    })
}

/// The transition a checked recovery decision commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DecidedTransition {
    /// Both endpoints report the same successful inclusion of the envelope.
    Succeeded(AgreedOutcome),
    /// Both endpoints report the same failed inclusion of the envelope.
    Failed {
        /// The agreed outcome.
        outcome: AgreedOutcome,
        /// The fee the chain charged, from zero to the envelope's cap.
        fee_charged: i64,
    },
    /// Both endpoints prove that the envelope can never apply.
    NotIncluded(NotIncludedProof),
}

/// A transition decided from one pass's two-endpoint evidence.
///
/// It binds the operation, the attempt, the exposed envelope digest, the snapshot
/// generation and the evidence digest. The recorder checks the generation and the
/// identity again before any accounting, so a decision from a stale snapshot or for
/// another attempt commits nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckedRecoveryDecision {
    operation_id: OperationId,
    attempt_index: u32,
    envelope_sha256: [u8; 32],
    generation: u64,
    evidence_digest: [u8; 32],
    ledgers: (u32, u32),
    transition: DecidedTransition,
    recovery: RecoveryUpdate,
}

/// What a pass proved about a recovery subject without an operation attempt, bound
/// to the subject and the snapshot generation.
pub(super) struct CheckedSubjectDecision {
    pub(super) subject: [u8; 32],
    pub(super) generation: u64,
    pub(super) transition: Option<DecidedTransition>,
    pub(super) sequence: Option<SequenceReleaseInput>,
    pub(super) digest: [u8; 32],
    pub(super) ledgers: (u32, u32),
}

impl CheckedRecoveryDecision {
    /// The decision for the attempt `link` that the subject's claim belongs to. `None`
    /// when the subject has no decided outcome.
    pub(super) fn from_claim(
        subject: &CheckedSubjectDecision,
        link: super::operations::OperationLink,
        signed: [u8; 32],
    ) -> Option<Self> {
        Some(Self {
            operation_id: link.operation_id,
            attempt_index: link.attempt_index,
            envelope_sha256: signed,
            generation: subject.generation,
            evidence_digest: subject.digest,
            ledgers: subject.ledgers,
            transition: subject.transition.clone()?,
            recovery: RecoveryUpdate::default(),
        })
    }
    /// The decision about `attempt`'s classic exposure. `evidence_digest` covers the
    /// ordered answers, and `ledgers` holds the deciding primary and oracle ledgers.
    /// `None` for an x402 exposure.
    pub(super) fn new(
        attempt: &RecoveryAttempt,
        evidence_digest: [u8; 32],
        ledgers: (u32, u32),
        transition: DecidedTransition,
        recovery: RecoveryUpdate,
    ) -> Option<Self> {
        let ExposureIdentity::Classic {
            envelope_sha256, ..
        } = attempt.exposure
        else {
            return None;
        };
        Some(Self {
            operation_id: attempt.operation_id,
            attempt_index: attempt.attempt_index,
            envelope_sha256,
            generation: attempt.generation,
            evidence_digest,
            ledgers,
            transition,
            recovery,
        })
    }

    pub(super) fn operation_id(&self) -> OperationId {
        self.operation_id
    }

    pub(super) fn attempt_index(&self) -> u32 {
        self.attempt_index
    }

    pub(super) fn envelope_sha256(&self) -> [u8; 32] {
        self.envelope_sha256
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn evidence_digest(&self) -> [u8; 32] {
        self.evidence_digest
    }

    pub(super) fn ledgers(&self) -> (u32, u32) {
        self.ledgers
    }

    pub(super) fn transition(&self) -> &DecidedTransition {
        &self.transition
    }

    pub(super) fn recovery(&self) -> &RecoveryUpdate {
        &self.recovery
    }
}

/// The detail of an envelope or result XDR that does not decode.
const XDR_MALFORMED: &str = "xdr_malformed";
/// The detail of a status its result code contradicts.
const STATUS_RESULT_MISMATCH: &str = "status_result_mismatch";
/// The detail of a charged fee below zero or above the envelope's cap.
const FEE_INVALID: &str = "fee_invalid";
/// The detail of differing inclusion close times.
const CLOSE_TIME_MISMATCH: &str = "close_time_mismatch";
/// The detail of differing statuses, or one inclusion beside a covered absence.
const STATUS_MISMATCH: &str = "status_mismatch";
/// The detail of differing inclusion ledgers.
const LEDGER_MISMATCH: &str = "ledger_mismatch";
/// The detail of a transaction hash other than the exposed one.
const HASH_MISMATCH: &str = "hash_mismatch";
/// The detail of an envelope other than the exposed one, or differing texts.
const ENVELOPE_MISMATCH: &str = "envelope_mismatch";
/// The detail of differing result texts.
const RESULT_MISMATCH: &str = "result_mismatch";

/// What one pass's two transaction answers say about an attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OutcomeClass {
    /// Both endpoints report the same valid inclusion of the exposed envelope.
    Decided(DecidedTransition),
    /// Both endpoints report the transaction missing and name their retained range.
    Absent,
    /// The answers differ or are invalid; the detail names why.
    Disagreement(&'static str),
    /// The answers decide nothing yet; the detail names why.
    Pending(&'static str),
}

/// Classifies the `[primary, oracle]` transaction answers against `attempt`'s
/// exposure.
///
/// An inclusion decides only when both endpoints report the same status, ledger,
/// close time and envelope and result texts, and the exposed transaction hash. The
/// envelope text must hash to the exposed digest, and both XDR texts must decode.
/// The result code must agree with the status, and the charged fee must lie from
/// zero to the envelope's cap.
#[must_use]
fn classify_outcome(attempt: &RecoveryAttempt, answers: &[OutcomeAnswer; 2]) -> OutcomeClass {
    let ExposureIdentity::Classic {
        envelope_sha256,
        tx_hash,
        ..
    } = &attempt.exposure
    else {
        return OutcomeClass::Pending(MISSING_FIELD);
    };
    classify_outcome_identity(*tx_hash, Some(*envelope_sha256), None, answers)
}

/// [`classify_outcome`] for a transaction hash. `signed` is the digest of the
/// exposed envelope. A claim that never bound its signed envelope passes `claimed`
/// instead, and the included transaction must then match the claimed unsigned
/// identity.
fn classify_outcome_identity(
    tx_hash: [u8; 32],
    signed: Option<[u8; 32]>,
    claimed: Option<(
        stellar_agent_core::profile::caip2::Caip2,
        &super::ledger::DomainBinding,
    )>,
    answers: &[OutcomeAnswer; 2],
) -> OutcomeClass {
    use OutcomeClass as C;
    if answers.iter().any(|answer| answer.time_defect.is_some()) {
        return C::Disagreement(INVALID_TIME);
    }
    let included = |status: Option<&str>| matches!(status, Some("SUCCESS" | "FAILED"));
    let [primary, oracle] = answers;
    let statuses = (primary.status.as_deref(), oracle.status.as_deref());
    match statuses {
        (Some("NOT_FOUND"), Some("NOT_FOUND")) => {
            return match answers.iter().find_map(OutcomeAnswer::defect) {
                Some(defect) => C::Pending(defect),
                None => C::Absent,
            };
        }
        (left, right) if included(left) && included(right) => {
            if left != right {
                return C::Disagreement(STATUS_MISMATCH);
            }
        }
        (left, right) if included(left) || included(right) => {
            // One inclusion beside an absence that covers its ledger disagrees;
            // an absence that does not reach it yet is pending.
            let (inclusion, absence) = if included(left) {
                (primary, oracle)
            } else {
                (oracle, primary)
            };
            return match (inclusion.ledger, absence.latest_ledger) {
                (Some(ledger), Some(latest)) if latest >= ledger => {
                    C::Disagreement(STATUS_MISMATCH)
                }
                _ => C::Pending(MISSING_FIELD),
            };
        }
        _ => return C::Pending(MISSING_FIELD),
    }
    if let Some(defect) = answers.iter().find_map(OutcomeAnswer::defect) {
        return C::Pending(defect);
    }
    if primary.ledger != oracle.ledger {
        return C::Disagreement(LEDGER_MISMATCH);
    }
    if primary.created_at != oracle.created_at {
        return C::Disagreement(CLOSE_TIME_MISMATCH);
    }
    let local = stellar_agent_core::hex::encode(&tx_hash);
    if answers
        .iter()
        .any(|answer| answer.tx_hash.as_deref() != Some(local.as_str()))
    {
        return C::Disagreement(HASH_MISMATCH);
    }
    if primary.envelope_xdr != oracle.envelope_xdr {
        return C::Disagreement(ENVELOPE_MISMATCH);
    }
    if primary.result_xdr != oracle.result_xdr {
        return C::Disagreement(RESULT_MISMATCH);
    }
    let (Some(status), Some(ledger), Some(created_at), Some(envelope), Some(result)) = (
        primary.status.as_deref(),
        primary.ledger,
        primary.created_at,
        primary.envelope_xdr.as_deref(),
        primary.result_xdr.as_deref(),
    ) else {
        return C::Pending(MISSING_FIELD);
    };
    let envelope_sha256: [u8; 32] = Sha256::digest(envelope).into();
    if signed.is_some_and(|signed| envelope_sha256 != signed) {
        return C::Disagreement(ENVELOPE_MISMATCH);
    }
    let limits = |text: &str| stellar_agent_xdr_limits::untrusted_decode_limits(text.len());
    let (Ok(decoded), Ok(decoded_result)) = (
        <stellar_xdr::TransactionEnvelope as stellar_xdr::ReadXdr>::from_xdr_base64(
            envelope,
            limits(envelope),
        ),
        <stellar_xdr::TransactionResult as stellar_xdr::ReadXdr>::from_xdr_base64(
            result,
            limits(result),
        ),
    ) else {
        return C::Disagreement(XDR_MALFORMED);
    };
    if let Some((
        chain,
        super::ledger::DomainBinding::Transaction {
            unsigned_envelope_sha256,
            source,
            sequence,
            max_time,
            tx_hash: bound_hash,
        },
    )) = claimed
    {
        let Some((digest, included_source, included_sequence, included_bound)) =
            crate::operation_entry::recovered_unsigned_identity(&decoded)
        else {
            return C::Disagreement(ENVELOPE_MISMATCH);
        };
        if digest != *unsigned_envelope_sha256
            || included_source != *source
            || included_sequence != *sequence
            || max_time.is_none_or(|bound| bound != included_bound)
            || bound_hash != &tx_hash
            || crate::submit::compute_local_tx_hash_hex(&decoded, chain.network_passphrase())
                .ok()
                .as_deref()
                != Some(local.as_str())
        {
            return C::Disagreement(ENVELOPE_MISMATCH);
        }
    } else if signed.is_none() {
        return C::Pending(MISSING_FIELD);
    }
    let success = crate::submit::is_success_result(&decoded_result.result);
    if success != (status == "SUCCESS") {
        return C::Disagreement(STATUS_RESULT_MISMATCH);
    }
    let cap = match &decoded {
        stellar_xdr::TransactionEnvelope::TxV0(envelope) => i64::from(envelope.tx.fee),
        stellar_xdr::TransactionEnvelope::Tx(envelope) => i64::from(envelope.tx.fee),
        stellar_xdr::TransactionEnvelope::TxFeeBump(envelope) => envelope.tx.fee,
    };
    let fee_charged = decoded_result.fee_charged;
    if !(0..=cap).contains(&fee_charged) {
        return C::Disagreement(FEE_INVALID);
    }
    let outcome = AgreedOutcome {
        status: status.to_owned(),
        ledger,
        created_at,
        result_xdr: result.to_owned(),
        envelope_xdr_sha256: envelope_sha256,
    };
    C::Decided(if success {
        DecidedTransition::Succeeded(outcome)
    } else {
        DecidedTransition::Failed {
            outcome,
            fee_charged,
        }
    })
}

/// The account answers of both endpoints, or the defect that keeps them from
/// deciding.
type AccountRead = Result<[AccountAnswer; 2], &'static str>;

/// The detail of an account answer below its endpoint's readiness ledger.
const ACCOUNT_LEDGER_REGRESSED: &str = "account.ledger_regressed";

/// The detail of an account the endpoint reports missing. Only when both report it,
/// as after an account merge, may the history decide instead.
const ACCOUNT_NOT_FOUND: &str = "account.not_found";

/// The recorded sequence release, when both endpoints named the same ledger.
fn matched_sequence_release(attempt: &RecoveryAttempt) -> Option<SequenceReleaseInput> {
    attempt
        .sequence_release
        .filter(|release| release.primary_ledger == release.witness_ledger)
}

/// The end of a scan that was complete before this run read the transaction hash.
/// Only such a scan can decide: the later absences then cover its whole interval.
fn complete_history_end(
    run: &WireRecoveryRun,
    attempt: &RecoveryAttempt,
    configuration: &str,
) -> Option<u32> {
    run.scan
        .as_ref()
        .filter(|scan| scan.configuration == configuration && !attempt.recovery.history_incomplete)
        .and_then(|scan| scan.end.map(|(ledger, _)| ledger))
}

/// Proves that `attempt` was not included, after a recorded sequence release and
/// for a finite positive `max_time`. The caller passes two absent outcomes.
///
/// 1. By account: both account sequences lie strictly below the attempt's, in
///    ledgers at or past the release. The transaction then neither ran nor can
///    run.
/// 2. By complete history: both endpoints retain the ledgers from the
///    pre-exposure ledger to the end of the scan and report the transaction
///    absent, and no earlier read lost history.
///
/// An account read that fails or regresses proves nothing and stops here. An
/// account whose sequence reached the attempt's leaves the decision to the history.
///
/// # Errors
///
/// The pending detail when neither way proves the non-inclusion.
fn classify_non_inclusion(
    attempt: &RecoveryAttempt,
    outcome: &[OutcomeAnswer; 2],
    accounts: Option<&AccountRead>,
    history_end: Option<u32>,
) -> Result<NotIncludedProof, &'static str> {
    use super::operations::EndpointCoverage;
    let ExposureIdentity::Classic {
        sequence, max_time, ..
    } = attempt.exposure
    else {
        return Err(MISSING_FIELD);
    };
    let Some(release) = matched_sequence_release(attempt) else {
        return Err("sequence_pending");
    };
    if max_time == 0 || max_time == u64::MAX {
        return Err("untimed");
    }
    let bounds = [release.primary_ledger, release.witness_ledger];
    match accounts {
        Some(Err(defect)) => return Err(defect),
        Some(Ok(answers)) => {
            let covered = answers.iter().zip(bounds).all(|(answer, bound)| {
                answer.sequence.is_some_and(|seen| seen < sequence)
                    && answer.latest_ledger.is_some_and(|latest| latest >= bound)
            });
            if covered {
                let coverage = |index: usize| {
                    let latest = answers[index].latest_ledger.unwrap_or(bounds[index]);
                    EndpointCoverage {
                        first_ledger: attempt.pre_exposure_ledger.unwrap_or(bounds[index]),
                        last_ledger: latest,
                        latest_ledger: latest,
                        oldest_ledger: outcome[index].oldest_ledger.unwrap_or(latest),
                    }
                };
                return Ok(NotIncludedProof::AccountSequence {
                    primary: coverage(0),
                    witness: coverage(1),
                });
            }
        }
        None => {}
    }
    let Some(pre_exposure) = attempt.pre_exposure_ledger else {
        return Err("history_incomplete");
    };
    if attempt.recovery.history_incomplete {
        return Err("history_incomplete");
    }
    let end = history_end.unwrap_or(release.primary_ledger);
    let mut coverage = [None, None];
    for (index, answer) in outcome.iter().enumerate() {
        match (
            answer.status.as_deref(),
            answer.oldest_ledger,
            answer.latest_ledger,
            answer.time_defect,
        ) {
            (Some("NOT_FOUND"), Some(oldest), Some(latest), None)
                if oldest <= pre_exposure && latest >= end =>
            {
                coverage[index] = Some(EndpointCoverage {
                    first_ledger: pre_exposure,
                    last_ledger: latest,
                    latest_ledger: latest,
                    oldest_ledger: oldest,
                });
            }
            _ => return Err("coverage_pending"),
        }
    }
    match coverage {
        [Some(primary), Some(witness)] => {
            Ok(NotIncludedProof::CompleteHistory { primary, witness })
        }
        _ => Err("coverage_pending"),
    }
}

/// What a pass's evidence yields for an attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Observed {
    /// An outcome or a non-inclusion decides the attempt.
    Decided(DecidedTransition),
    /// The first sequence release, from the ledger scans.
    SequenceReleased(SequenceReleaseInput),
    /// The outcomes disagree. Nothing below an outcome is then decided.
    Disagreement(&'static str),
    /// Nothing decides yet.
    Pending(&'static str),
}

/// Selects at most one transition for `attempt`: an outcome, then the first
/// sequence release from `sequence`, then a non-inclusion. An outcome disagreement
/// blocks both of the latter, because one endpoint may have seen the inclusion. A
/// recorded matched release is kept and not replaced.
#[must_use]
fn observe(
    attempt: &RecoveryAttempt,
    outcome: Option<&[OutcomeAnswer; 2]>,
    sequence: Option<SequenceReleaseInput>,
    accounts: Option<&AccountRead>,
    history_end: Option<u32>,
) -> Observed {
    let class = outcome.map(|answers| classify_outcome(attempt, answers));
    match &class {
        Some(OutcomeClass::Decided(transition)) => return Observed::Decided(transition.clone()),
        Some(OutcomeClass::Disagreement(detail)) => return Observed::Disagreement(detail),
        _ => {}
    }
    if matched_sequence_release(attempt).is_none() {
        return match sequence {
            Some(release) => Observed::SequenceReleased(release),
            None => Observed::Pending(match class {
                Some(OutcomeClass::Pending(detail)) => detail,
                _ => "sequence_pending",
            }),
        };
    }
    match (class, outcome) {
        (Some(OutcomeClass::Absent), Some(answers)) => {
            match classify_non_inclusion(attempt, answers, accounts, history_end) {
                Ok(proof) => Observed::Decided(DecidedTransition::NotIncluded(proof)),
                Err(detail) => Observed::Pending(detail),
            }
        }
        (Some(OutcomeClass::Pending(detail)), _) => Observed::Pending(detail),
        _ => Observed::Pending(MISSING_FIELD),
    }
}

/// The results of a bounded recovery call.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Requests issued under each allowance.
    pub requests: RecoveryRequests,
    /// The attempts whose evaluation was committed. After a refused commit, one more may
    /// have become durable.
    pub evaluated: usize,
    /// The first evidence this pass could not obtain or use.
    pub missing: Option<RecoveryFailure>,
    /// The verified results and scheduling advice of the retained classic attempts.
    pub attempts: Vec<RecoveryAttemptResult>,
    /// The typed refusal. It says whether the state was unreadable.
    pub refusal: Option<RecoveryRefusal>,
    /// The verified result of a recovery subject without a retained operation
    /// attempt.
    pub(crate) subject: Option<RecoverySubjectResult>,
}

/// One attempt's verified state.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryAttemptResult {
    /// The authenticated transaction hash.
    pub tx_hash: [u8; 32],
    /// The chain result, or advice on the missing evidence.
    pub(crate) result: RecoveryResult,
    /// The committed decision, with the state of its receipt projection.
    pub(crate) settlement: Option<super::operations::CommittedDecision>,
    /// The spent reservations, when the stored run could be interpreted.
    pub(crate) reservations: Option<u8>,
    /// The next ledger of the stored history scan.
    next_unread: Option<u32>,
    /// The owning operation.
    operation_id: OperationId,
    /// The attempt index.
    attempt_index: u32,
    /// The ledger a complete history must start at.
    history_start: Option<u32>,
    /// The scheduling state.
    pub(crate) view: RecoveryRunView,
    /// The last stop. A stop before the reservation is advice and is not stored.
    pub stop: Option<RecoveryStop>,
    // Whether recovery can select the attempt. When it cannot, no status call makes
    // progress.
    selectable: bool,
}

impl RecoveryReport {
    pub(crate) fn require_evidence(self) -> Result<Self, RecoveryError> {
        match self.missing {
            Some(failure) => Err(RecoveryError::NeedsEvidence(failure)),
            None => Ok(self),
        }
    }
}

/// Runs the one bounded recovery driver of [`recover_outcomes`] and returns
/// its report, with per-attempt results, evaluated counts and matched-release
/// selection. A hash limits evaluation to its matching classic attempt.
///
/// # Errors
/// Returns the errors of [`recover_outcomes`].
#[cfg(any(test, feature = "test-helpers"))]
pub async fn recover_sequences(
    store: &PersistedWindowStore,
    profile: &Profile,
    pair: EndpointPair<'_>,
    writer: &Arc<Mutex<AuditWriter>>,
    tx_hash: Option<&[u8; 32]>,
) -> Result<RecoveryReport, RecoveryError> {
    recover_outcomes(store, profile, pair, writer, tx_hash).await
}

/// Describes the selected sequences after a refused commit, from one verified read.
/// A failed commit can leave either the old or the new image.
fn sequence_failure_detail(status: &OperationStatus<'_>, attempts: &[RecoveryAttempt]) -> String {
    let (states, refusal) = match status.sequence_release_states(attempts) {
        Ok(states) => (states, String::new()),
        Err(error) => (
            vec![None; attempts.len()],
            format!("; progress read refused with {}", error.submission_code()),
        ),
    };
    let released = states.iter().filter(|state| **state == Some(true)).count();
    let held = states.iter().filter(|state| **state == Some(false)).count();
    let unavailable = states.iter().filter(|state| state.is_none()).count();
    format!(
        "selected sequences: {released} released, {held} held, {unavailable} unavailable{refusal}"
    )
}

/// Adds the verified progress of `selected` to a store refusal: its released and held
/// sequences, the released native `candidates`, and the attempts with a committed
/// decision. Any other refusal returns unchanged.
fn progress_context(
    status: &OperationStatus<'_>,
    selected: &[RecoveryAttempt],
    candidates: &[ReleaseObligation],
    now_ms: u64,
    error: RecoveryError,
) -> RecoveryError {
    if !matches!(error, RecoveryError::Store(_)) {
        return error;
    }
    let mut detail = sequence_failure_detail(status, selected);
    if !candidates.is_empty() {
        let released = status.release_candidates(None).map_or_else(
            |_| "unavailable".to_owned(),
            |open| {
                let done = candidates.iter().filter(|c| !open.contains(c)).count();
                format!("{done} of {}", candidates.len())
            },
        );
        detail.push_str(&format!("; native releases: {released}"));
    }
    let decided = selected
        .iter()
        .filter(|a| {
            matches!(
                status.recovery_run_view(a.operation_id, a.attempt_index, now_ms),
                Ok(Some(RecoveryRunView {
                    state: RecoveryRunState::Resolved,
                    ..
                }))
            )
        })
        .count();
    if decided > 0 {
        detail.push_str(&format!("; decided: {decided}"));
    }
    error.with_context(detail)
}

/// One evaluated attempt: the evidence to commit and, when it decides, the
/// transition with its digest and deciding ledgers.
struct Evaluated {
    attempt: RecoveryAttempt,
    input: EvidenceInput,
    decision: Option<(DecidedTransition, [u8; 32], (u32, u32))>,
    stop: Option<RecoveryStop>,
}

/// Reads one account through the attempt allowance. The inner error is the pending
/// detail. The outer error is the call deadline.
async fn account_read(
    client: &StellarRpcClient,
    account: &str,
    shared: &SharedObservation,
    budget: &mut Budget,
) -> Result<Result<AccountAnswer, &'static str>, ReadFailure> {
    if let Err(failure) = budget.charge(false) {
        return match failure {
            ReadFailure::Deadline => Err(failure),
            ReadFailure::Pending | ReadFailure::Failed(_) => Ok(Err("request_allowance")),
        };
    }
    budget.context(budget.context.0, RecoveryMethod::GetLedgerEntries, None);
    match tokio::time::timeout_at(
        budget.deadline,
        crate::account::fetch_account_recovery(client, account, &shared.report),
    )
    .await
    {
        Err(_) => {
            budget.failed(RecoveryReason::Deadline);
            Err(ReadFailure::Deadline)
        }
        Ok(Ok(observed)) => {
            use stellar_agent_core::policy::v1::AccountReservesView;
            Ok(Ok(AccountAnswer {
                sequence: Some(observed.view().sequence_number),
                latest_ledger: observed.observation().map(|seen| seen.ledger_sequence),
            }))
        }
        Ok(Err(crate::client::RecoveryReadError::Validation(WalletError::Network(
            stellar_agent_core::error::NetworkError::AccountLedgerRegressed { .. },
        )))) => {
            budget.failed(RecoveryReason::AccountUnavailable);
            Ok(Err(ACCOUNT_LEDGER_REGRESSED))
        }
        Ok(Err(crate::client::RecoveryReadError::Validation(WalletError::Network(
            stellar_agent_core::error::NetworkError::AccountNotFound { .. },
        )))) => {
            budget.failed(RecoveryReason::AccountUnavailable);
            Ok(Err(ACCOUNT_NOT_FOUND))
        }
        Ok(Err(error)) => {
            budget.failed(read_failure(&error));
            Ok(Err("endpoint_unreachable"))
        }
    }
}

/// The evidence rows of the endpoints marked in `read`, when the other endpoint's
/// read failed. The missing side hashes as an all-null answer. No decision follows
/// from these rows.
fn partial_rows(
    answers: &[OutcomeAnswer; 2],
    read: [bool; 2],
    shared_ledgers: (Option<u32>, Option<u32>),
) -> Result<Vec<EvidenceRowInput>, WindowStoreError> {
    let digest = outcome_digest(answers)?;
    Ok([
        (
            read[0],
            &answers[0],
            EvidenceEndpoint::Primary,
            shared_ledgers.0,
        ),
        (
            read[1],
            &answers[1],
            EvidenceEndpoint::Witness,
            shared_ledgers.1,
        ),
    ]
    .into_iter()
    .filter(|(done, ..)| *done)
    .filter_map(|(_, answer, endpoint, fallback)| answer.row(endpoint, digest, fallback))
    .collect())
}

/// The evidence row of the one account answer, when the other endpoint's account read
/// failed. The failed side hashes as an all-null answer. No decision follows from
/// this row.
fn partial_account_rows(
    reads: [Result<AccountAnswer, &'static str>; 2],
    shared_ledgers: (Option<u32>, Option<u32>),
) -> Result<Vec<EvidenceRowInput>, WindowStoreError> {
    if reads[0].is_ok() == reads[1].is_ok() {
        return Ok(Vec::new());
    }
    let answers = reads.map(Result::unwrap_or_default);
    let digest = account_digest(&answers)?;
    Ok([
        (&reads[0], EvidenceEndpoint::Primary, shared_ledgers.0),
        (&reads[1], EvidenceEndpoint::Witness, shared_ledgers.1),
    ]
    .into_iter()
    .filter_map(|(read, endpoint, fallback)| {
        read.as_ref()
            .ok()
            .and_then(|answer| answer.row(endpoint, digest, fallback))
    })
    .collect())
}

/// Evaluates one attempt from its transaction answers, its ledger reads and, after a
/// recorded release, the account answers.
#[allow(
    clippy::too_many_arguments,
    reason = "the observations and the durable history gate"
)]
fn evaluate_outcome(
    attempt: &RecoveryAttempt,
    outcome: Option<[OutcomeAnswer; 2]>,
    scans: (Option<&Scan>, Option<&Scan>),
    accounts: Option<AccountRead>,
    shared_ledgers: (Option<u32>, Option<u32>),
    now_ms: u64,
    detail: &str,
    history_end: Option<u32>,
) -> Result<Evaluated, WindowStoreError> {
    // An endpoint whose retention starts after the pre-exposure ledger could have
    // dropped the inclusion. The flag is set before the classification, and it is
    // stored, so no later pass takes the history for complete.
    let mut seen = attempt.clone();
    if let Some(answers) = &outcome
        && answers.iter().any(|answer| {
            answer.oldest_ledger.is_some_and(|oldest| {
                attempt
                    .pre_exposure_ledger
                    .is_none_or(|pre_exposure| oldest > pre_exposure)
            })
        })
    {
        seen.recovery.history_incomplete = true;
    }
    let attempt = &seen;
    let outcome_read = outcome.is_some();
    let mut input = evaluate(attempt, scans.0, scans.1, now_ms, detail)?;
    let sequence = input.sequence_released.take();
    let observed = observe(
        attempt,
        outcome.as_ref(),
        sequence,
        accounts.as_ref(),
        history_end,
    );
    let mut update = input.recovery.take().unwrap_or_default();
    let mut decision = None;
    if let Some(answers) = &outcome {
        let digest = outcome_digest(answers)?;
        input.rows.extend(
            [
                answers[0].row(EvidenceEndpoint::Primary, digest, shared_ledgers.0),
                answers[1].row(EvidenceEndpoint::Witness, digest, shared_ledgers.1),
            ]
            .into_iter()
            .flatten(),
        );
    }
    let account_answers = accounts.as_ref().and_then(|read| read.as_ref().ok());
    if let Some(answers) = account_answers {
        let digest = account_digest(answers)?;
        input.rows.extend(
            [
                answers[0].row(EvidenceEndpoint::Primary, digest, shared_ledgers.0),
                answers[1].row(EvidenceEndpoint::Witness, digest, shared_ledgers.1),
            ]
            .into_iter()
            .flatten(),
        );
    }
    input.rows.truncate(super::operations::MAX_EVIDENCE_ROWS);
    match observed {
        Observed::Decided(transition) => {
            let answers = outcome.unwrap_or_default();
            let mut digest = outcome_digest(&answers)?;
            let mut ledgers = (
                answers[0].latest_ledger.unwrap_or_default(),
                answers[1].latest_ledger.unwrap_or_default(),
            );
            if let (
                DecidedTransition::NotIncluded(NotIncludedProof::AccountSequence { .. }),
                Some(accounts),
            ) = (&transition, account_answers)
            {
                let mut hasher = Sha256::new();
                hasher.update(digest);
                hasher.update(account_digest(accounts)?);
                digest = hasher.finalize().into();
                ledgers = (
                    accounts[0].latest_ledger.unwrap_or_default(),
                    accounts[1].latest_ledger.unwrap_or_default(),
                );
            }
            update.disagreements = 0;
            update.last_outcome = Some("concurring".to_owned());
            update.diagnostic = None;
            decision = Some((transition, digest, ledgers));
        }
        Observed::SequenceReleased(release) => input.sequence_released = Some(release),
        Observed::Disagreement(detail) => {
            update.disagreements = attempt.recovery.disagreements.saturating_add(1);
            update.last_outcome = Some("disagreement".to_owned());
            update.diagnostic = Some(detail.to_owned());
        }
        Observed::Pending(observed) => {
            if update.last_outcome.as_deref() == Some("disagreement") {
                update.disagreements = attempt.recovery.disagreements.saturating_add(1);
            } else {
                update.disagreements = attempt.recovery.disagreements;
                update.last_outcome = Some("evidence_pending".to_owned());
                // Without both answers, the caller's detail names why nothing decides, such as
                // an unreachable endpoint.
                update.diagnostic = Some(if outcome_read {
                    observed.to_owned()
                } else {
                    detail.to_owned()
                });
            }
        }
    }
    input.recovery = Some(update);
    Ok(Evaluated {
        attempt: attempt.clone(),
        input,
        decision,
        stop: None,
    })
}

fn run_view(attempt: &RecoveryAttempt, now: u64) -> RecoveryRunView {
    let ExposureIdentity::Classic { max_time, .. } = attempt.exposure else {
        unreachable!()
    };
    normalize_recovery_run(
        attempt.recovery_run.as_ref(),
        max_time,
        attempt.send_by_ms,
        false,
        now,
    )
}

/// The stored stop of a pass: from `failure` when a read failed, otherwise from
/// `reason` and `stage`. An automatic stop gets its next retry time, which for an
/// unexpired envelope is not before its expiry.
fn contextual_stop(
    failure: Option<RecoveryFailure>,
    reason: RecoveryStopReason,
    stage: RecoveryStage,
    target: Option<u32>,
    now: u64,
    count: u8,
    max_time: u64,
) -> Result<RecoveryStop, WindowStoreError> {
    use RecoveryStage as S;
    use RecoveryStopReason as R;
    let (reason, stage, roles, ledger) = failure.map_or(
        (
            reason,
            stage,
            vec![RecoveryRole::Primary, RecoveryRole::Oracle],
            None,
        ),
        |f| {
            let reason = match f.reason {
                RecoveryReason::ResponseTooLarge => R::ResponseTooLarge,
                RecoveryReason::RateLimited => R::RateLimited,
                RecoveryReason::Transport => R::Transport,
                RecoveryReason::MissingField => R::MissingField,
                RecoveryReason::Lagging => R::Lagging,
                RecoveryReason::Deadline => R::Deadline,
                RecoveryReason::RequestBudget => R::RequestBudget,
                RecoveryReason::AccountUnavailable => R::AccountUnavailable,
                RecoveryReason::CoverageRequired => R::CoverageRequired,
                RecoveryReason::HistoryLost => R::HistoryLost,
                RecoveryReason::MissingProvenance => R::MissingProvenance,
                RecoveryReason::Disagreement => R::Disagreement,
                RecoveryReason::RecoveryRequired
                | RecoveryReason::Running
                | RecoveryReason::RetriesExhausted
                | RecoveryReason::AwaitingExpiry
                | RecoveryReason::Untimed
                | RecoveryReason::ClockRegression
                | RecoveryReason::RecordUnusable
                | RecoveryReason::Interrupted
                | RecoveryReason::ConfigurationRequired => reason,
            };
            let stage = match f.method {
                RecoveryMethod::GetNetwork => S::Identity,
                RecoveryMethod::GetHealth => S::Health,
                RecoveryMethod::GetTransaction => S::Hash,
                RecoveryMethod::GetLedgers => S::Target,
                RecoveryMethod::GetLedgerEntries => S::Account,
            };
            (
                reason,
                stage,
                vec![if f.endpoint == RecoveryEndpoint::Primary {
                    RecoveryRole::Primary
                } else {
                    RecoveryRole::Oracle
                }],
                f.ledger,
            )
        },
    );
    let stage = if matches!(reason, R::RequestBudget | R::ClockRegression) {
        S::Lease
    } else {
        stage
    };
    let method = match stage {
        S::Hash => Some(RecoveryRunMethod::GetTransaction),
        S::Target => Some(RecoveryRunMethod::GetLedgers),
        S::Account if reason != R::RecordUnusable => Some(RecoveryRunMethod::GetLedgerEntries),
        _ => None,
    };
    let roles = if stage == S::Lease || reason == R::RecordUnusable {
        Vec::new()
    } else if matches!(reason, R::Disagreement | R::MissingProvenance) {
        vec![RecoveryRole::Primary, RecoveryRole::Oracle]
    } else {
        roles
    };
    let class = classify_recovery_stop(reason, stage);
    let earliest_retry_ms = if class == RecoveryClass::Automatic {
        Some(
            recovery_retry_time(now, count)?.max(if reason == R::AwaitingExpiry {
                recovery_expiry(max_time).unwrap_or(0)
            } else {
                0
            }),
        )
    } else {
        None
    };
    Ok(RecoveryStop {
        reason,
        stage,
        method,
        roles,
        ledger,
        target,
        stopped_at_ms: now,
        class,
        earliest_retry_ms,
    })
}

struct Driver<'a> {
    requirements: ProtectionRequirements,
    surface: RecoverySurface,
    store: &'a PersistedWindowStore,
    profile: &'a Profile,
    writer: &'a Arc<Mutex<AuditWriter>>,
    /// Whether an explicit request may run a stopped attempt before its retry time.
    retry: bool,
    /// The obligations this call may release once both endpoints prove them due.
    candidates: &'a [ReleaseObligation],
}

impl Driver<'_> {
    /// Reads `attempt` again and checks that this run still owns it.
    ///
    /// # Errors
    ///
    /// `Invalid` when the exposure or the stored run changed.
    fn fresh(
        &self,
        attempt: &RecoveryAttempt,
        owner: &WireRecoveryRun,
    ) -> Result<RecoveryAttempt, WindowStoreError> {
        #[cfg(test)]
        driver_tests::before_fresh();
        let ExposureIdentity::Classic { tx_hash, .. } = attempt.exposure else {
            unreachable!()
        };
        OperationStatus::new(self.store, self.profile)
            .outcome_snapshot(Some(&tx_hash))?
            .into_iter()
            .find(|fresh| {
                fresh.operation_id == attempt.operation_id
                    && fresh.attempt_index == attempt.attempt_index
                    && fresh.exposure == attempt.exposure
                    && fresh.recovery_run.as_ref().and_then(|r| r.record()) == Some(owner)
            })
            .ok_or_else(|| WindowStoreError::Invalid {
                detail: "recovery snapshot is stale".into(),
            })
    }

    /// Commits one run write. The transitions it committed go to `committed`, even when
    /// a later part of the write refuses.
    fn write(
        &self,
        committed: &mut CommittedBatch,
        attempt: &RecoveryAttempt,
        input: &EvidenceInput,
        run: &WireRecoveryRun,
        decision: Option<&CheckedRecoveryDecision>,
    ) -> Result<(), WindowStoreError> {
        #[cfg(test)]
        let _fault = driver_tests::before_write(input, run, decision.is_some());
        let mut writer = self.writer.lock().map_err(|_| WindowStoreError::Invalid {
            detail: "audit writer mutex is poisoned".into(),
        })?;
        let mut recorder = OperationRecorder::new(
            self.store,
            self.profile,
            &mut *writer,
            uuid::Uuid::new_v4().to_string(),
        );
        let written = recorder.write_recovery_run(self.surface, attempt, input, run, decision);
        committed.append(recorder.take_committed());
        written
    }

    /// Releases each candidate that both endpoints prove due, without an operator's
    /// clear. The window checks each one again under its lock.
    ///
    /// A release starts only before the call deadline and while both observations are
    /// fresh. A committed release stands when a later one stops or refuses.
    fn release_due(
        &self,
        committed: &mut CommittedBatch,
        pair: [&SharedObservation; 2],
        now_ms: u64,
        budget: &mut Budget,
    ) -> Result<(), WindowStoreError> {
        if self.candidates.is_empty() {
            return Ok(());
        }
        let observation = pair[0].paired(pair[1], now_ms);
        let due: Vec<_> = OperationStatus::new(self.store, self.profile)
            .release_obligations(Some(observation))?
            .into_iter()
            .filter(|due| {
                self.candidates.iter().any(|candidate| {
                    (candidate.operation_id, candidate.attempt_index)
                        == (due.operation_id, due.attempt_index)
                })
            })
            .collect();
        if due.is_empty() {
            return Ok(());
        }
        let mut writer = self.writer.lock().map_err(|_| WindowStoreError::Invalid {
            detail: "audit writer mutex is poisoned".into(),
        })?;
        let mut recorder = OperationRecorder::new(
            self.store,
            self.profile,
            &mut *writer,
            uuid::Uuid::new_v4().to_string(),
        );
        let mut released = Ok(());
        for obligation in due {
            #[cfg(test)]
            driver_tests::before_release(budget);
            if Instant::now() >= budget.deadline || pair.iter().any(|shared| shared.stale()) {
                budget.context(RecoveryEndpoint::Primary, RecoveryMethod::GetHealth, None);
                budget.failed(if Instant::now() >= budget.deadline {
                    RecoveryReason::Deadline
                } else {
                    RecoveryReason::Lagging
                });
                break;
            }
            released = recorder
                .release_obligation(
                    obligation.operation_id,
                    obligation.attempt_index,
                    observation,
                    false,
                )
                .map(|_| ());
            if released.is_err() {
                break;
            }
        }
        committed.append(recorder.take_committed());
        released
    }
}

/// What one call returns besides its durable writes.
struct Collected {
    /// The reached attempts, each reserved and then stopped or decided.
    evaluated: Vec<Evaluated>,
    /// Requests issued under each allowance.
    requests: RecoveryRequests,
    /// The first evidence the call could not obtain or use.
    missing: Option<RecoveryFailure>,
    /// The cause that left the remaining attempts unread. It is not stored.
    unreached: Option<RecoveryFailure>,
}

/// Checks both endpoints, releases the due candidates of `driver`, then reserves and
/// stops or decides each of `attempts` that is due, within the request allowances
/// and the call deadline. With `driver.retry`, an eligible stopped attempt runs
/// before its retry time.
async fn collect_outcomes(
    driver: &Driver<'_>,
    pair: &EndpointPair<'_>,
    attempts: &[RecoveryAttempt],
    now_ms: u64,
    committed: &mut CommittedBatch,
    budget: &mut Budget,
) -> Result<Collected, RecoveryError> {
    let call_deadline = budget.deadline;
    let mut first_missing = None;
    let mut evaluated = Vec::new();
    let prefix = |budget: &Budget| Collected {
        evaluated: Vec::new(),
        requests: budget.used,
        missing: budget.failure,
        unreached: budget.failure,
    };
    let oracle_client = match pair.verify(driver.requirements, budget).await {
        Ok(oracle) => oracle,
        Err(IdentityFailure::Refused(error)) => return Err(RecoveryError::EndpointIdentity(error)),
        Err(IdentityFailure::Read) => return Ok(prefix(budget)),
    };
    budget.context(RecoveryEndpoint::Primary, RecoveryMethod::GetHealth, None);
    let primary = match shared_observation(pair.primary, budget, now_ms).await {
        Ok(shared) => shared,
        Err(_) => return Ok(prefix(budget)),
    };
    let observation = Some(primary.window(now_ms));
    budget.context(RecoveryEndpoint::Oracle, RecoveryMethod::GetHealth, None);
    let oracle = match shared_observation(oracle_client, budget, now_ms).await {
        Ok(shared) => shared,
        Err(_) => return Ok(prefix(budget)),
    };
    driver.release_due(committed, [&primary, &oracle], now_ms, budget)?;
    let configuration = recovery_configuration_digest(driver.profile);
    for attempt in attempts {
        budget.deadline = call_deadline;
        if Instant::now() >= budget.deadline {
            budget.failed(RecoveryReason::Deadline);
            break;
        }
        if budget.used.attempt >= ATTEMPT_REQUESTS {
            budget.context(
                RecoveryEndpoint::Primary,
                RecoveryMethod::GetTransaction,
                None,
            );
            budget.failed(RecoveryReason::RequestBudget);
            break;
        }
        if primary.stale() || oracle.stale() {
            budget.context(
                if primary.stale() {
                    RecoveryEndpoint::Primary
                } else {
                    RecoveryEndpoint::Oracle
                },
                RecoveryMethod::GetHealth,
                None,
            );
            budget.failed(RecoveryReason::Lagging);
            break;
        }
        let ExposureIdentity::Classic {
            tx_hash,
            max_time,
            sequence,
            ..
        } = attempt.exposure
        else {
            continue;
        };
        let started = super::store::now_ms()?;
        let view = run_view(attempt, started);
        let explicit =
            driver.retry && explicit_retry_eligible(&view, attempt.recovery_run.as_ref(), started);
        if !explicit
            && !recovery_runnable(
                &view,
                attempt.recovery_run.as_ref(),
                started,
                &configuration,
            )
        {
            continue;
        }
        let saved_scan = attempt
            .recovery_run
            .as_ref()
            .and_then(|r| r.record())
            .and_then(|r| r.scan.clone())
            .filter(|_| !explicit || explicit_retry_keeps_scan(&view));
        // An explicit run starts the count of automatic runs again.
        let spent = if explicit {
            0
        } else {
            attempt
                .recovery_run
                .as_ref()
                .and_then(|r| r.record())
                .map_or(0, |r| r.automatic_runs)
        };
        let mut run = WireRecoveryRun {
            version: if saved_scan.is_some() {
                RECOVERY_RUN_VERSION_SCAN
            } else {
                RECOVERY_RUN_VERSION_BASE
            },
            exposure: recovery_exposure_digest(
                attempt.operation_id,
                attempt.attempt_index,
                &attempt.exposure,
            )?,
            phase: RecoveryRunPhase::Running,
            run_started_ms: started,
            run_deadline_ms: recovery_deadline(started)?,
            automatic_runs: spent
                .checked_add(1)
                .filter(|n| *n <= MAX_AUTOMATIC_RECOVERY_RUNS)
                .ok_or_else(|| WindowStoreError::Invalid {
                    detail: "recovery_schedule_overflow".into(),
                })?,
            consecutive_stops: if explicit { 0 } else { view.effective_stops },
            stop: None,
            scan: saved_scan,
        };
        // Refuses before the reservation when the stop of this run could not name its
        // retry time.
        recovery_retry_time(run.run_deadline_ms, run.consecutive_stops)?;
        driver.write(
            committed,
            attempt,
            &EvidenceInput {
                observation,
                ..EvidenceInput::default()
            },
            &run,
            None,
        )?;
        let mut owned = driver.fresh(attempt, &run)?;
        let lease_deadline = run
            .run_deadline_ms
            .checked_sub(super::store::now_ms()?)
            .and_then(|remaining| Instant::now().checked_add(Duration::from_millis(remaining)))
            .unwrap_or_else(Instant::now);
        budget.deadline = call_deadline.min(lease_deadline);
        let timed = recovery_expiry(max_time).is_some();
        budget.attempt_limit = budget
            .used
            .attempt
            .checked_add(if timed {
                TIMED_ATTEMPT_REQUESTS
            } else {
                UNTIMED_ATTEMPT_REQUESTS
            })
            .ok_or_else(|| WindowStoreError::Invalid {
                detail: "recovery_schedule_overflow".into(),
            })?;
        #[cfg(test)]
        driver_tests::configure_budget(budget);
        let history_end = complete_history_end(&run, &owned, &configuration);
        let target = history_end.or(timed.then_some(
            primary
                .report
                .latest_ledger
                .min(oracle.report.latest_ledger),
        ));
        let source_usable = owned
            .account
            .as_deref()
            .is_some_and(|a| a.starts_with('G') && super::operations::account_id_shaped(a));
        let hash = stellar_xdr::Hash(tx_hash);
        let mut answers = [OutcomeAnswer::default(), OutcomeAnswer::default()];
        let mut interrupted = false;
        let mut read = [false, false];
        for (index, ((slot, client), done)) in answers
            .iter_mut()
            .zip([pair.primary, oracle_client])
            .zip(&mut read)
            .enumerate()
        {
            budget.context(
                if index == 0 {
                    RecoveryEndpoint::Primary
                } else {
                    RecoveryEndpoint::Oracle
                },
                RecoveryMethod::GetTransaction,
                None,
            );
            match budget.read(false, client.recovery_transaction(&hash)).await {
                Ok(observed) => {
                    if observed.status.as_deref() == Some("NOT_FOUND")
                        && !not_found_covers(&observed, target)
                    {
                        budget.failed(RecoveryReason::MissingField);
                    }
                    *slot = OutcomeAnswer::from_observed(&observed);
                    *done = true;
                }
                Err(ReadFailure::Deadline) => interrupted = true,
                Err(_) => {}
            }
            if interrupted {
                break;
            }
        }
        let read_all = read == [true, true];
        let mut seeded = owned.clone();
        let mut scans = (None, None);
        let class = classify_outcome(&owned, &answers);
        if timed
            && source_usable
            && read_all
            && budget.failure.is_none()
            && class == OutcomeClass::Absent
            && matched_sequence_release(&owned).is_none()
        {
            let target = primary
                .report
                .latest_ledger
                .min(oracle.report.latest_ledger);
            let left = history(pair.primary, &primary, budget, &seeded, true, target).await;
            let right = history(oracle_client, &oracle, budget, &seeded, false, target).await;
            scans = (left.ok().flatten(), right.ok().flatten());
            let mut release = evaluate(
                &seeded,
                scans.0.as_ref(),
                scans.1.as_ref(),
                now_ms,
                "expiry_boundary_pending",
            )?;
            if release.sequence_released.is_some() {
                release.rows.extend(partial_rows(
                    &answers,
                    read,
                    (
                        Some(primary.report.latest_ledger),
                        Some(oracle.report.latest_ledger),
                    ),
                )?);
                driver.write(committed, &owned, &release, &run, None)?;
                owned = driver.fresh(&owned, &run)?;
                seeded = owned.clone();
            }
        }
        let absent = answers
            .iter()
            .all(|answer| answer.status.as_deref() == Some("NOT_FOUND"));
        let mut accounts = None;
        let mut absent_accounts = false;
        let mut account_partial = Vec::new();
        if read_all
            && absent
            && timed
            && source_usable
            && budget.failure.is_none()
            && let Some(release) = matched_sequence_release(&owned)
            && let Some(account) = &owned.account
        {
            budget.context(
                RecoveryEndpoint::Primary,
                RecoveryMethod::GetLedgerEntries,
                None,
            );
            let left = account_read(pair.primary, account, &primary, budget).await;
            budget.context(
                RecoveryEndpoint::Oracle,
                RecoveryMethod::GetLedgerEntries,
                None,
            );
            let right = account_read(oracle_client, account, &oracle, budget).await;
            let (left, right) = (
                left.unwrap_or(Err("deadline")),
                right.unwrap_or(Err("deadline")),
            );
            let mut reads = [left, right];
            for ((read, bound), role) in reads
                .iter_mut()
                .zip([release.primary_ledger, release.witness_ledger])
                .zip([RecoveryEndpoint::Primary, RecoveryEndpoint::Oracle])
            {
                if read
                    .as_ref()
                    .is_ok_and(|answer| answer.latest_ledger.is_none_or(|latest| latest < bound))
                {
                    budget.context(role, RecoveryMethod::GetLedgerEntries, None);
                    budget.failed(RecoveryReason::AccountUnavailable);
                    *read = Err(ACCOUNT_LEDGER_REGRESSED);
                }
            }
            let [left, right] = reads;
            absent_accounts = matches!(
                (left, right),
                (Err(ACCOUNT_NOT_FOUND), Err(ACCOUNT_NOT_FOUND))
            );
            account_partial = partial_account_rows(
                [left, right],
                (
                    Some(primary.report.latest_ledger),
                    Some(oracle.report.latest_ledger),
                ),
            )?;
            accounts = if absent_accounts {
                budget.failure = None;
                None
            } else {
                Some(match (left, right) {
                    (Ok(left), Ok(right)) => Ok([left, right]),
                    (Err(ACCOUNT_LEDGER_REGRESSED), _) | (_, Err(ACCOUNT_LEDGER_REGRESSED)) => {
                        Err(ACCOUNT_LEDGER_REGRESSED)
                    }
                    (Err(detail), _) | (_, Err(detail)) => Err(detail),
                })
            };
        }
        let partial = if read_all {
            Vec::new()
        } else {
            partial_rows(
                &answers,
                read,
                (
                    Some(primary.report.latest_ledger),
                    Some(oracle.report.latest_ledger),
                ),
            )?
        };
        let missing_endpoint = read_all
            .then(|| classify_outcome(attempt, &answers))
            .filter(|class| matches!(class, OutcomeClass::Pending(MISSING_FIELD)))
            .and_then(|_| {
                answers
                    .iter()
                    .zip([RecoveryEndpoint::Primary, RecoveryEndpoint::Oracle])
                    .find(|(answer, _)| answer.defect() == Some(MISSING_FIELD))
                    .map(|(_, endpoint)| endpoint)
            });
        let (mut high_roles, mut high_ledger) = (Vec::new(), None);
        if let Some(Ok(answers)) = &accounts {
            for (answer, role) in answers
                .iter()
                .zip([RecoveryRole::Primary, RecoveryRole::Oracle])
            {
                if answer.sequence.is_some_and(|s| s >= sequence) {
                    high_roles.push(role);
                    high_ledger = high_ledger.or(answer.latest_ledger);
                }
            }
        }
        let mut scan_progress = run.scan.clone();
        if (absent_accounts || (!high_roles.is_empty() && matches!(&accounts, Some(Ok(_)))))
            && budget.failure.is_none()
            && let Some(release) = matched_sequence_release(&owned)
        {
            // The scan may use the whole call's allowance, so later attempts may stay unread.
            budget.attempt_limit = ATTEMPT_REQUESTS;
            let tips = [scans.0.as_ref(), scans.1.as_ref()]
                .map(|scan| scan.and_then(|s| s.answer.latest_ledger).unwrap_or(0));
            scan_history(
                [pair.primary, oracle_client],
                [(&primary, tips[0]), (&oracle, tips[1])],
                (owned.pre_exposure_ledger, release, max_time),
                &run.exposure,
                &configuration,
                &mut scan_progress,
                budget,
            )
            .await;
        }
        let mut evaluation = evaluate_outcome(
            &seeded,
            read_all.then_some(answers),
            (scans.0.as_ref(), scans.1.as_ref()),
            accounts,
            (
                Some(primary.report.latest_ledger),
                Some(oracle.report.latest_ledger),
            ),
            now_ms,
            if read_all {
                "expiry_boundary_pending"
            } else {
                "endpoint_unreachable"
            },
            history_end,
        )?;
        if let Some(endpoint) = missing_endpoint {
            budget.context(endpoint, RecoveryMethod::GetTransaction, None);
            budget.failed(RecoveryReason::MissingField);
        }
        if matches!(
            evaluation.decision,
            Some((
                DecidedTransition::NotIncluded(NotIncludedProof::CompleteHistory { .. }),
                _,
                _
            ))
        ) && history_end.is_none()
        {
            evaluation.decision = None;
            if let Some(recovery) = &mut evaluation.input.recovery {
                recovery.last_outcome = Some("evidence_pending".to_owned());
                recovery.diagnostic = Some("coverage_required".to_owned());
            }
            // An untimed attempt keeps its own stop, since no coverage can expire it.
            if timed {
                budget.context(
                    RecoveryEndpoint::Primary,
                    RecoveryMethod::GetLedgerEntries,
                    None,
                );
                budget.failed(RecoveryReason::CoverageRequired);
            }
        }
        evaluation.input.rows.extend(partial);
        evaluation.input.rows.extend(account_partial);
        evaluation
            .input
            .rows
            .truncate(super::operations::MAX_EVIDENCE_ROWS);
        // No decision follows a recorded failure.
        if budget.failure.is_some() {
            evaluation.decision = None;
        }
        let fresh = driver.fresh(&owned, &run)?;
        run.scan = scan_progress;
        run.version = if run.scan.is_some() {
            RECOVERY_RUN_VERSION_SCAN
        } else {
            RECOVERY_RUN_VERSION_BASE
        };
        if budget
            .failure
            .is_some_and(|f| f.reason == RecoveryReason::HistoryLost)
            && let Some(recovery) = &mut evaluation.input.recovery
        {
            recovery.history_incomplete = true;
        }
        let decision = evaluation
            .decision
            .clone()
            .and_then(|(transition, digest, ledgers)| {
                CheckedRecoveryDecision::new(
                    &fresh,
                    digest,
                    ledgers,
                    transition,
                    evaluation.input.recovery.clone().unwrap_or_default(),
                )
            });
        if decision.is_some() {
            run.phase = RecoveryRunPhase::Resolved;
            run.consecutive_stops = 0;
        } else {
            use RecoveryStage as S;
            use RecoveryStopReason as R;
            let (reason, stage) = if !source_usable {
                (R::RecordUnusable, S::Account)
            } else if matches!(class, OutcomeClass::Disagreement(_)) {
                (R::Disagreement, S::Hash)
            } else if !read_all || !matches!(class, OutcomeClass::Absent) {
                (R::MissingField, S::Hash)
            } else if !timed {
                (R::Untimed, S::Hash)
            } else if matched_sequence_release(&owned).is_some() {
                (R::CoverageRequired, S::Account)
            } else if evaluation
                .input
                .recovery
                .as_ref()
                .is_some_and(|r| r.last_outcome.as_deref() == Some("disagreement"))
            {
                (R::Disagreement, S::Target)
            } else {
                (R::AwaitingExpiry, S::Target)
            };
            let now = super::store::now_ms()?;
            let mut stop = contextual_stop(
                if source_usable { budget.failure } else { None },
                reason,
                stage,
                target,
                now.max(started),
                run.consecutive_stops,
                max_time,
            )?;
            if now < started {
                stop = contextual_stop(
                    None,
                    R::ClockRegression,
                    S::Lease,
                    target,
                    started,
                    run.consecutive_stops,
                    max_time,
                )?;
            }
            if stop.reason == R::CoverageRequired && !high_roles.is_empty() {
                stop.roles = high_roles;
                stop.ledger = high_ledger;
            }
            run.phase = RecoveryRunPhase::Stopped;
            run.consecutive_stops =
                run.consecutive_stops
                    .checked_add(1)
                    .ok_or_else(|| WindowStoreError::Invalid {
                        detail: "recovery_schedule_overflow".into(),
                    })?;
            run.stop = Some(stop.clone());
            evaluation.stop = Some(stop);
        }
        driver.write(
            committed,
            &fresh,
            &evaluation.input,
            &run,
            decision.as_ref(),
        )?;
        evaluation.attempt = fresh;
        #[cfg(test)]
        tests::capture_evaluation(&evaluation);
        evaluated.push(evaluation);
        budget.completed += 1;
        first_missing = first_missing.or(budget.failure.take());
        #[cfg(test)]
        driver_tests::after_attempt().await;
    }
    Ok(Collected {
        evaluated,
        requests: budget.used,
        missing: first_missing.or(budget.failure),
        unreached: budget.failure,
    })
}

/// Whether a `NOT_FOUND` answer names a valid retained range that reaches `target`.
fn not_found_covers(observed: &crate::ObservedTransaction, target: Option<u32>) -> bool {
    let closes = (
        canonical_time(observed.oldest_ledger_close_time.as_ref()),
        canonical_time(observed.latest_ledger_close_time.as_ref()),
    );
    matches!(
        (observed.oldest_ledger, observed.latest_ledger, closes),
        (Some(oldest), Some(latest), (Ok(Some(first)), Ok(Some(last))))
            if oldest > 0
                && oldest <= latest
                && first > 0
                && first <= last
                && target.is_none_or(|t| latest >= t)
    )
}

/// Runs `recover_outcomes_committed` as [`RecoverySurface::Dispatch`] with
/// `retry = false` and a fresh committed batch.
///
/// # Errors
/// Returns the errors of `recover_outcomes_committed`.
#[cfg(any(test, feature = "test-helpers"))]
pub async fn recover_outcomes(
    store: &PersistedWindowStore,
    profile: &Profile,
    pair: EndpointPair<'_>,
    writer: &Arc<Mutex<AuditWriter>>,
    tx_hash: Option<&[u8; 32]>,
) -> Result<RecoveryReport, RecoveryError> {
    recover_outcomes_committed(
        store,
        profile,
        pair,
        writer,
        tx_hash,
        false,
        RecoverySurface::Dispatch,
        &mut CommittedBatch::default(),
    )
    .await
}

/// Runs one bounded recovery call over the oldest runnable classic attempts.
///
/// A hash narrows the call to its attempt or, without one, to its subject without an
/// operation attempt. The call reads a selected attempt only when it is due, when a
/// changed configuration reopens it, or when `retry` starts an explicit run. An attempt
/// that `retry` may not reserve keeps every selected attempt from being read.
///
/// First, an exposed attempt that a crash left in `Sending` moves to
/// `SentOutcomeUnknown`. Then the call checks both endpoints and releases the native
/// obligations that both prove due, at the smaller of their ledgers and close times.
/// Last, each due attempt reserves a lease and is stopped or decided. An untimed
/// obligation needs the operator's clear and is not released here.
///
/// The caller replaces the receipts and acknowledges the decisions afterwards. Every
/// committed transition is appended to `committed` and stays there after a later
/// refusal. `surface` names the caller in the audit rows of checked subjects.
///
/// The call verifies no host. Protected recovery requires a `pair` whose hosts the
/// enablement verified in the same process.
///
/// # Errors
///
/// Returns snapshot, audit and commit errors. An endpoint on another network or
/// protocol refuses before any attempt is reserved, released or decided. A store
/// refusal of a later write returns [`RecoveryError::Context`] with the verified
/// progress. What was committed before a refusal stands.
#[allow(
    clippy::too_many_arguments,
    reason = "the pass arguments plus the audited surface and the caller's batch"
)]
pub(crate) async fn recover_outcomes_committed(
    store: &PersistedWindowStore,
    profile: &Profile,
    pair: EndpointPair<'_>,
    writer: &Arc<Mutex<AuditWriter>>,
    tx_hash: Option<&[u8; 32]>,
    retry: bool,
    surface: RecoverySurface,
    committed: &mut CommittedBatch,
) -> Result<RecoveryReport, RecoveryError> {
    match recover_reported(
        store, profile, pair, writer, tx_hash, retry, surface, committed,
    )
    .await
    {
        Err(error) if error.report().is_none() => {
            let report = RecoveryReport::refused(
                &OperationStatus::new(store, profile),
                tx_hash,
                error.code(),
                None,
            );
            Err(error.with_report(report))
        }
        result => result,
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "the arguments of recover_outcomes_committed"
)]
async fn recover_reported(
    store: &PersistedWindowStore,
    profile: &Profile,
    pair: EndpointPair<'_>,
    writer: &Arc<Mutex<AuditWriter>>,
    tx_hash: Option<&[u8; 32]>,
    retry: bool,
    surface: RecoverySurface,
    committed: &mut CommittedBatch,
) -> Result<RecoveryReport, RecoveryError> {
    let status = OperationStatus::new(store, profile);
    let now_ms = super::store::now_ms()?;
    let Some(requirements) = status.recovery_requirements(None)? else {
        return Ok(RecoveryReport::default());
    };
    if status.has_exposed_sending(tx_hash)? {
        let mut guard = writer.lock().map_err(|_| WindowStoreError::Invalid {
            detail: "audit writer mutex is poisoned".to_owned(),
        })?;
        let mut recorder = OperationRecorder::new(
            store,
            profile,
            &mut *guard,
            uuid::Uuid::new_v4().to_string(),
        );
        recorder.promote_exposed_sending(tx_hash)?;
        committed.append(recorder.take_committed());
    }
    let attempts = status.runnable_snapshot(tx_hash, now_ms)?;
    if attempts.is_empty() && tx_hash.is_some() {
        let (_, subjects) = status.detached_snapshot(tx_hash)?;
        if !subjects.is_empty() {
            return recover_detached(
                store,
                profile,
                &pair,
                writer,
                tx_hash,
                retry,
                surface,
                requirements,
                committed,
            )
            .await;
        }
    }
    // An untimed release needs the operator's clear, so it starts no pass.
    let candidates: Vec<_> = status
        .release_candidates(tx_hash)?
        .into_iter()
        .filter(|candidate| candidate.kind != ObligationKind::TerminalUntimed)
        .collect();
    if attempts.is_empty() && candidates.is_empty() {
        return RecoveryReport::read(&status, tx_hash, now_ms).map_err(RecoveryError::from);
    }
    // A refused explicit request selects no attempt, so it neither reads nor
    // writes for one that is due anyway.
    let refused = retry
        && attempts
            .iter()
            .any(|a| explicit_retry_refused(a.recovery_run.as_ref(), now_ms));
    let configuration = recovery_configuration_digest(profile);
    let runnable: Vec<_> = attempts
        .iter()
        .filter(|a| {
            let view = run_view(a, now_ms);
            !refused
                && ((retry && explicit_retry_eligible(&view, a.recovery_run.as_ref(), now_ms))
                    || recovery_runnable(&view, a.recovery_run.as_ref(), now_ms, &configuration))
        })
        .cloned()
        .collect();
    let mut report = RecoveryReport::default();
    let mut unreached = None;
    let evaluated = if runnable.is_empty() && candidates.is_empty() {
        Vec::new()
    } else {
        let driver = Driver {
            requirements,
            surface,
            store,
            profile,
            writer,
            retry,
            candidates: &candidates,
        };
        let mut budget = Budget::new();
        let collected = collect_outcomes(&driver, &pair, &runnable, now_ms, committed, &mut budget)
            .await
            .map_err(|error| {
                let mut report = RecoveryReport::refused(&status, tx_hash, error.code(), None);
                report.requests = budget.used;
                report.evaluated = budget.completed;
                report.missing = budget.failure;
                if matches!(error, RecoveryError::EndpointIdentity(_)) {
                    for entry in &mut report.attempts {
                        if runnable.iter().any(|a| {
                            a.operation_id == entry.operation_id
                                && a.attempt_index == entry.attempt_index
                        }) {
                            entry.view.state = RecoveryRunState::Stopped(
                                RecoveryStopReason::ConfigurationRequired,
                            );
                            entry.view.class = Some(RecoveryClass::Explicit);
                            entry.view.earliest_retry_ms = None;
                            entry.result = RecoveryResult::NeedsEvidence {
                                reason: RecoveryReason::ConfigurationRequired,
                                missing: budget.failure,
                                next_action: RecoveryAction::EvidenceRequired,
                            };
                        }
                    }
                }
                progress_context(&status, &runnable, &candidates, now_ms, error).with_report(report)
            })?;
        report.requests = collected.requests;
        unreached = collected.unreached;
        report.missing = collected.missing;
        report.evaluated = collected.evaluated.len();
        collected.evaluated
    };
    let now_ms = super::store::now_ms()?;
    report.attempts = RecoveryReport::read(&status, tx_hash, now_ms)?.attempts;
    if report.missing.is_some() {
        report.refusal = Some(RecoveryRefusal {
            code: NEEDS_EVIDENCE_CODE,
            state_unavailable: false,
            message: None,
        });
    } else if refused {
        report.refusal = Some(RecoveryRefusal {
            code: SubmissionError::RecoveryRetryRefused.code(),
            state_unavailable: false,
            message: None,
        });
    }
    for attempt in &attempts {
        let mut view = status
            .recovery_run_view(attempt.operation_id, attempt.attempt_index, now_ms)?
            .unwrap_or_else(|| run_view(attempt, now_ms));
        let done = evaluated.iter().find(|e| {
            e.attempt.operation_id == attempt.operation_id
                && e.attempt.attempt_index == attempt.attempt_index
        });
        let mut stop = done.map_or_else(
            || attempt.recovery_run.as_ref()?.record()?.stop.clone(),
            |e| e.stop.clone(),
        );
        if done.is_none()
            && runnable.contains(attempt)
            && let Some(failure) = unreached
        {
            let ExposureIdentity::Classic { max_time, .. } = attempt.exposure else {
                unreachable!()
            };
            let mut advice = contextual_stop(
                pair.oracle.map(|_| failure),
                if pair.oracle.is_none() {
                    RecoveryStopReason::ConfigurationRequired
                } else {
                    RecoveryStopReason::MissingField
                },
                if pair.oracle.is_none() {
                    RecoveryStage::Configuration
                } else {
                    RecoveryStage::Selection
                },
                None,
                now_ms,
                0,
                max_time,
            )?;
            if pair.oracle.is_none() {
                advice.roles = vec![RecoveryRole::Oracle];
            }
            view.state = RecoveryRunState::Stopped(advice.reason);
            view.class = Some(advice.class);
            view.earliest_retry_ms = advice.earliest_retry_ms;
            stop = Some(advice);
        }
        if let Some(entry) = report.attempts.iter_mut().find(|entry| {
            entry.operation_id == attempt.operation_id
                && entry.attempt_index == attempt.attempt_index
        }) {
            entry.view = view;
            entry.stop = stop;
            entry.refresh_result();
        }
    }
    Ok(report)
}

/// Runs one bounded pass over a recovery subject without an operation attempt: a
/// signed claim, or an exposure no operation owns. It decides from an inclusion and
/// can release the sequence, but proves no non-inclusion.
///
/// Every transition its writes commit is appended to `committed`, also when a later
/// step refuses.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "shared bounded pass over detached recovery subjects with the caller's batch"
)]
async fn recover_detached(
    store: &PersistedWindowStore,
    profile: &Profile,
    pair: &EndpointPair<'_>,
    writer: &Arc<Mutex<AuditWriter>>,
    tx_hash: Option<&[u8; 32]>,
    retry: bool,
    surface: RecoverySurface,
    requirements: ProtectionRequirements,
    committed: &mut CommittedBatch,
) -> Result<RecoveryReport, RecoveryError> {
    use super::recovery_run::RecoveryRunSnapshot;
    let status = OperationStatus::new(store, profile);
    let mut budget = Budget::new();
    let configuration = recovery_configuration_digest(profile);
    let (generation, subjects) = status.detached_snapshot(tx_hash)?;
    let now = super::store::now_ms()?;
    let refused_retry = retry
        && subjects.iter().any(|subject| {
            subject.decision.is_none()
                && subject.recovery_binding().is_some_and(|binding| {
                    let snapshot = RecoveryRunSnapshot::for_subject(
                        subject.run.as_ref(),
                        &binding,
                        subject.max_time.unwrap_or(0),
                        &subject.source,
                        false,
                    );
                    explicit_retry_refused(snapshot.as_ref(), now)
                })
        });
    let selected = (!refused_retry)
        .then(|| {
            subjects
                .into_iter()
                .filter(|subject| subject.decision.is_none())
                .find_map(|subject| {
                    let binding = subject.recovery_binding()?;
                    let max_time = subject.max_time.unwrap_or(0);
                    let snapshot = RecoveryRunSnapshot::for_subject(
                        subject.run.as_ref(),
                        &binding,
                        max_time,
                        &subject.source,
                        false,
                    );
                    let view = normalize_recovery_run(
                        snapshot.as_ref(),
                        max_time,
                        subject.send_by_ms,
                        false,
                        now,
                    );
                    let explicit = retry && explicit_retry_eligible(&view, snapshot.as_ref(), now);
                    (!explicit_retry_refused(snapshot.as_ref(), now)
                        && (explicit
                            || recovery_runnable(&view, snapshot.as_ref(), now, &configuration)))
                    .then_some((subject, binding, snapshot, view, explicit))
                })
        })
        .flatten();
    let Some((subject, binding, snapshot, view, explicit)) = selected else {
        let mut report = RecoveryReport::read(&status, tx_hash, now)?;
        if refused_retry {
            report.refusal = Some(RecoveryRefusal {
                code: SubmissionError::RecoveryRetryRefused.code(),
                state_unavailable: false,
                message: None,
            });
        }
        return Ok(report);
    };
    let read_prefix_report = |budget: &Budget,
                              reason: Option<RecoveryReason>|
     -> Result<RecoveryReport, RecoveryError> {
        let mut report = RecoveryReport::read(&status, tx_hash, now)?;
        report.requests = budget.used;
        report.missing = budget.failure;
        if budget.failure.is_some() {
            report.refusal = Some(RecoveryRefusal {
                code: NEEDS_EVIDENCE_CODE,
                state_unavailable: false,
                message: None,
            });
        }
        if let Some(reason) = reason {
            let entry = report.subject.get_or_insert_with(|| {
                RecoverySubjectResult::missing_evidence(
                    &stellar_agent_core::hex::encode(&subject.tx_hash),
                    reason,
                )
            });
            entry.result = RecoveryResult::NeedsEvidence {
                reason,
                missing: budget.failure,
                next_action: if reason == RecoveryReason::ConfigurationRequired {
                    RecoveryAction::EvidenceRequired
                } else {
                    RecoveryAction::TargetedStatus
                },
            };
            if reason == RecoveryReason::ConfigurationRequired {
                entry.class = Some(RecoveryClass::Explicit);
                entry.earliest_retry_ms = None;
            }
        }
        Ok(report)
    };
    let oracle_client = match pair.verify(requirements, &mut budget).await {
        Ok(oracle) => oracle,
        Err(IdentityFailure::Refused(error)) => {
            let mut report =
                read_prefix_report(&budget, Some(RecoveryReason::ConfigurationRequired))?;
            report.refusal = Some(RecoveryRefusal {
                code: error.code(),
                state_unavailable: false,
                message: None,
            });
            return Err(RecoveryError::EndpointIdentity(error).with_report(report));
        }
        Err(IdentityFailure::Read) => {
            return read_prefix_report(&budget, budget.failure.map(|f| f.reason));
        }
    };
    budget.context(RecoveryEndpoint::Primary, RecoveryMethod::GetHealth, None);
    let primary = shared_observation(pair.primary, &mut budget, now).await;
    budget.context(RecoveryEndpoint::Oracle, RecoveryMethod::GetHealth, None);
    let oracle = shared_observation(oracle_client, &mut budget, now).await;
    let (Ok(primary), Ok(oracle)) = (primary, oracle) else {
        return read_prefix_report(&budget, budget.failure.map(|f| f.reason));
    };
    let started = super::store::now_ms()?;
    let mut run = WireRecoveryRun {
        version: RECOVERY_RUN_VERSION_BASE,
        exposure: binding,
        phase: RecoveryRunPhase::Running,
        run_started_ms: started,
        run_deadline_ms: recovery_deadline(started)?,
        automatic_runs: if explicit {
            1
        } else {
            snapshot
                .as_ref()
                .and_then(|saved| saved.record())
                .map_or(1, |saved| saved.automatic_runs.saturating_add(1))
        },
        consecutive_stops: if explicit { 0 } else { view.effective_stops },
        stop: None,
        scan: None,
    };
    let mut write = |generation,
                     expected: &super::operations::DetachedRecovery,
                     run: &WireRecoveryRun,
                     proof: Option<&CheckedSubjectDecision>| {
        let mut writer = writer.lock().map_err(|_| WindowStoreError::Invalid {
            detail: "audit writer mutex is poisoned".to_owned(),
        })?;
        let mut recorder = OperationRecorder::new(
            store,
            profile,
            &mut *writer,
            uuid::Uuid::new_v4().to_string(),
        );
        let written = recorder.write_detached_recovery(surface, generation, expected, run, proof);
        committed.append(recorder.take_committed());
        written
    };
    write(generation, &subject, &run, None)?;
    let (generation, fresh) = status.detached_snapshot(tx_hash)?;
    let owned = fresh
        .into_iter()
        .find(|saved| saved.key == subject.key && saved.run.as_ref() == Some(&run))
        .ok_or_else(|| WindowStoreError::Invalid {
            detail: "recovery subject lease changed".to_owned(),
        })?;
    let max_time = owned.max_time.unwrap_or(0);
    let timed = recovery_expiry(max_time).is_some();
    budget.attempt_limit = if timed {
        TIMED_ATTEMPT_REQUESTS
    } else {
        UNTIMED_ATTEMPT_REQUESTS
    };
    budget.deadline = budget.deadline.min(
        Instant::now()
            + Duration::from_millis(run.run_deadline_ms.saturating_sub(super::store::now_ms()?)),
    );
    let mut answers = [OutcomeAnswer::default(), OutcomeAnswer::default()];
    for (index, client) in [pair.primary, oracle_client].into_iter().enumerate() {
        budget.context(
            if index == 0 {
                RecoveryEndpoint::Primary
            } else {
                RecoveryEndpoint::Oracle
            },
            RecoveryMethod::GetTransaction,
            None,
        );
        if let Ok(answer) = budget
            .read(
                false,
                client.recovery_transaction(&stellar_xdr::Hash(owned.tx_hash)),
            )
            .await
        {
            answers[index] = OutcomeAnswer::from_observed(&answer);
        }
    }
    let class = classify_outcome_identity(
        owned.tx_hash,
        owned.signed,
        if owned.signed.is_none() {
            owned
                .binding
                .as_ref()
                .map(|binding| (requirements.chain(), binding))
        } else {
            None
        },
        &answers,
    );
    let mut proof = CheckedSubjectDecision {
        subject: owned.key,
        generation,
        transition: None,
        sequence: None,
        digest: outcome_digest(&answers)?,
        ledgers: (
            answers[0].latest_ledger.unwrap_or(0),
            answers[1].latest_ledger.unwrap_or(0),
        ),
    };
    // An untimed subject has no expiry bound, so its stops name no target.
    let target = timed.then(|| {
        primary
            .report
            .latest_ledger
            .min(oracle.report.latest_ledger)
    });
    let mut close_times_disagree = false;
    if let OutcomeClass::Decided(transition) = &class {
        proof.transition = Some(transition.clone());
    } else if class == OutcomeClass::Absent
        && let Some(target) = target
        && owned.sequence_release.is_none()
        && budget.failure.is_none()
        && !primary.stale()
        && !oracle.stale()
        && answers
            .iter()
            .all(|answer| answer.latest_ledger.is_some_and(|latest| latest >= target))
    {
        let left =
            history_for_bound(pair.primary, &primary, &mut budget, max_time, true, target).await;
        let right =
            history_for_bound(oracle_client, &oracle, &mut budget, max_time, false, target).await;
        if let (Ok(Some(left)), Ok(Some(right))) = (left, right) {
            if close_time_mismatch(&left, &right).is_some() {
                close_times_disagree = true;
            } else if let Some(seq) = sequence_from_scans(&left, &right) {
                proof.sequence = Some(seq);
                proof.digest = answer_digest(&[left.answer, right.answer])?;
                proof.ledgers = (seq.primary_ledger, seq.witness_ledger);
            }
        }
    }
    let seq_released_now = proof.sequence.is_some() || owned.sequence_release.is_some();
    if proof.transition.is_some() {
        run.phase = RecoveryRunPhase::Resolved;
        run.consecutive_stops = 0;
    } else {
        let (reason, stage) = if matches!(class, OutcomeClass::Disagreement(_)) {
            (RecoveryStopReason::Disagreement, RecoveryStage::Hash)
        } else if close_times_disagree {
            (RecoveryStopReason::Disagreement, RecoveryStage::Target)
        } else if budget.failure.is_some() {
            (RecoveryStopReason::MissingField, RecoveryStage::Hash)
        } else if class == OutcomeClass::Absent && !timed {
            (RecoveryStopReason::Untimed, RecoveryStage::Hash)
        } else if class == OutcomeClass::Absent && seq_released_now {
            (RecoveryStopReason::CoverageRequired, RecoveryStage::Account)
        } else if class == OutcomeClass::Absent && timed {
            (RecoveryStopReason::AwaitingExpiry, RecoveryStage::Target)
        } else {
            (RecoveryStopReason::MissingField, RecoveryStage::Hash)
        };
        run.phase = RecoveryRunPhase::Stopped;
        run.stop = Some(contextual_stop(
            budget.failure,
            reason,
            stage,
            target,
            super::store::now_ms()?,
            run.consecutive_stops,
            max_time,
        )?);
        run.consecutive_stops = run.automatic_runs;
    }
    write(generation, &owned, &run, Some(&proof))?;
    let mut report = RecoveryReport::read(&status, tx_hash, super::store::now_ms()?)?;
    report.requests = budget.used;
    report.evaluated = 1;
    report.missing = budget.failure;
    if report.missing.is_some() {
        report.refusal = Some(RecoveryRefusal {
            code: NEEDS_EVIDENCE_CODE,
            state_unavailable: false,
            message: None,
        });
    }
    Ok(report)
}

/// Runs `claim` under the window lock with the committed sequence releases and the
/// approval carriers of `operation`, the operation the claim continues.
///
/// The window is verified first, so an unverifiable one refuses before `claim`. The
/// `_writer` borrow proves that the caller holds the audit writer, which keeps the
/// lock order: writer, window, then the receipt lock that `claim` takes.
pub(crate) fn with_sequence_releases<T>(
    store: &PersistedWindowStore,
    profile: &Profile,
    _writer: &AuditWriter,
    operation: Option<super::OperationId>,
    claim: impl FnOnce(&dyn SequenceReleases) -> T,
) -> Result<T, WindowStoreError> {
    store.ensure_parent_dir()?;
    let _window =
        WindowStoreLock::acquire_for_with_retry(store.path(), &profile.policy_window_state_key_id)?;
    super::OperationStatus::new(store, profile).read_raw()?;
    Ok(claim(&super::ApprovalLineage::new(
        store, profile, operation,
    )))
}

/// What a submission observed before it exposed its transaction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubmissionObservation {
    /// The smaller latest ledger of both endpoints, where a complete history must start.
    /// `None` without an oracle answer.
    pub pre_exposure_ledger: Option<u32>,
    /// The primary's observation, which does not depend on the oracle. `None` when the
    /// clock could not be read.
    pub observation: Option<WindowObservation>,
}

/// Observes the ledger bounds before a submission, from the primary's readiness
/// `report` and at most two oracle requests under `deadline`.
///
/// The caller must have passed the primary readiness check, since no primary request is
/// sent here. A failed oracle read does not stop the submission: it leaves
/// `pre_exposure_ledger` absent, and recovery can then prove no complete history.
pub async fn submission_observation(
    oracle: Option<&StellarRpcClient>,
    report: &OperationalReport,
    deadline: Instant,
) -> SubmissionObservation {
    let observation = super::store::now_ms()
        .ok()
        .map(|observed_at_ms| WindowObservation {
            ledger: report.latest_ledger,
            close_time_floor_ms: report.close_time_unix.saturating_mul(1_000),
            observed_at_ms,
        });
    let oracle = match oracle {
        Some(client) => oracle_latest_ledger(client, deadline).await,
        None => None,
    };
    SubmissionObservation {
        pre_exposure_ledger: oracle.map(|ledger| report.latest_ledger.min(ledger)),
        observation,
    }
}

/// The deadline of the oracle read before a submission.
///
/// It is at most half of `authorization`'s remaining lifetime and at most the
/// one-ledger read timeout, so a slow oracle leaves time to sign and send.
#[must_use]
pub fn bound_read_deadline<C: crate::CheckedChain>(
    authorization: &crate::checked::authorization::Authorization<
        C,
        crate::checked::authorization::Transaction,
    >,
) -> Instant {
    let remaining_ms = crate::clock::now_ms().map_or(0, |now_ms| {
        authorization.header.expires_at_ms.saturating_sub(now_ms)
    });
    let share = Duration::from_millis(remaining_ms / 2);
    Instant::now() + share.min(crate::operational::LEDGER_READ_TIMEOUT)
}

/// The oracle's latest ledger, from an answer that also names a valid retained
/// range.
async fn oracle_latest_ledger(client: &StellarRpcClient, deadline: Instant) -> Option<u32> {
    let latest =
        crate::operational::await_before_deadline(deadline, client.inner.get_latest_ledger())
            .await?
            .ok()?;
    let answer = crate::operational::await_before_deadline(
        deadline,
        client
            .inner
            .get_ledgers(LedgerStart::Ledger(latest.sequence), Some(PAGE_SIZE), None),
    )
    .await?
    .ok()?;
    (answer.latest_ledger > 0 && answer.oldest_ledger <= answer.latest_ledger)
        .then_some(answer.latest_ledger)
}

/// Leaves a canonical operation under `business_id` whose one attempt ended
/// in a checked, projected non-inclusion, and a sent receipt of that attempt
/// holding `nonce`, so the attempt carries the nonce to a successor of the
/// same operation. The attempt runs under a policy authority of the pinned
/// policy; no durable approval record names `nonce`. Returns the operation.
///
/// It serves receipt checks only. It builds a state production never
/// writes: a receipt that holds an approval nonce under a policy authority
/// with no durable approval record, so no admission past the receipt check
/// can run on it.
///
/// # Errors
/// Returns the store's refusal of any step, and a receipt-store failure or a
/// receipt claim that records no new receipt as [`WindowStoreError::Invalid`].
#[cfg(feature = "test-helpers")]
#[doc(hidden)]
pub fn canonical_retry_fixture(
    store: &PersistedWindowStore,
    profile: &Profile,
    receipts: &stellar_agent_core::profile::receipt::ReceiptStore,
    business_id: &str,
    nonce: &str,
) -> Result<super::OperationHandle, WindowStoreError> {
    use super::{
        AttemptAuthorization, AttemptEnvelope, AttemptRequest, BusinessId, DomainBinding,
        EndpointCoverage, IntentSlot, MintAuthority, MintRequest, OpenOutcome, OpenRequest,
        OperationAudit, OperationKind, OperationLink, OperationState, OperationTool,
        TransitionEvidence,
    };
    use stellar_agent_core::policy::pin::{self, PinScope, PinState};
    struct Discard;
    impl OperationAudit for Discard {
        fn append(
            &mut self,
            _entry: stellar_agent_core::audit_log::AuditEntry,
        ) -> Result<(), String> {
            Ok(())
        }
    }
    let invalid = |detail: String| WindowStoreError::Invalid { detail };
    let pinned = {
        let lock = WindowStoreLock::acquire_for(store.path(), &profile.policy_window_state_key_id)?;
        match pin::read(&lock, &PinScope::for_profile(store.path(), profile)) {
            Ok(PinState::Present(pin)) => pin,
            other => {
                return Err(invalid(format!(
                    "the fixture needs a policy pin: {other:?}"
                )));
            }
        }
    };
    let digest = [0x6c; 32];
    let signed = [0x6d; 32];
    let tx_hash = [0x6e; 32];
    let sequence = 7_i64;
    let now = crate::clock::now_ms().map_err(|error| invalid(error.to_string()))?;
    let mut audit = Discard;
    let mut recorder = OperationRecorder::new(store, profile, &mut audit, "retry-fixture");
    let OpenOutcome::New(handle) = recorder.open(&OpenRequest {
        business_id: Some(
            BusinessId::parse(business_id).map_err(|error| invalid(error.to_string()))?,
        ),
        tool: OperationTool::CliPay,
        kind: OperationKind::Pay,
        intent: IntentSlot::Canonical {
            intent_digest: digest,
            intent: serde_json::json!({ "fixture": "retry" }),
        },
        envelope_xdr: None,
        prepared_decision: None,
        rule_ttl_ms: None,
    })?
    else {
        return Err(invalid("the fixture business id is taken".to_owned()));
    };
    let link = OperationLink {
        operation_id: handle.id(),
        attempt_index: 1,
    };
    let authority = MintAuthority::Policy(super::PolicyAuthorityBinding {
        policy_digest: pinned.digest(),
        policy_sequence: pinned.sequence(),
        rule_index: 0,
        evaluated_at_ms: now,
        governing_until_ms: now + 600_000,
        scope: stellar_agent_core::protected::decision::AuthorityScope::Classic,
    });
    let mint = MintRequest {
        pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
        chain: profile.chain_id,
        binding: DomainBinding::Transaction {
            unsigned_envelope_sha256: [0x6f; 32],
            tx_hash,
            source: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN".to_owned(),
            sequence,
            max_time: None,
        },
        consumer: crate::checked::CheckedConsumer::CliPay,
        policy_sequence: pinned.sequence(),
        policy_digest: pinned.digest(),
        authority,
        chain_deadline_ms: None,
        restriction_end_ms: None,
        authorization_ttl_ms: 60_000,
        bindings: crate::checked::digest::BindingFacts {
            endpoint: None,
            signer: [1; 32],
            policy: [2; 32],
            enablement: [3; 32],
            witness: None,
            reservation: None,
            authority: [4; 32],
            audit: [5; 32],
            restriction: None,
        },
        holds: vec![],
        parent: None,
        operation: Some(link),
        intent_digest: Some(digest),
        predecessor: None,
        approval_operation: None,
        native_reservation: None,
        floor: None,
    };
    let started = recorder.begin_attempt(
        &handle,
        &AttemptRequest {
            envelope: Some(AttemptEnvelope {
                xdr: "AAAARETRYFIXTURE".to_owned(),
                unsigned_envelope_sha256: [0x6f; 32],
            }),
            authorization: AttemptAuthorization::Mint(Box::new(mint.clone())),
            send_by_ms: u64::MAX,
        },
    )?;
    let minted = started
        .minted
        .ok_or_else(|| invalid("the fixture begin minted nothing".to_owned()))?;
    store.claim_minted_for_test(profile, &mint, &minted)?;
    recorder.expose(
        handle.id(),
        1,
        &ExposureIdentity::Classic {
            envelope_sha256: signed,
            tx_hash,
            sequence,
            max_time: 0,
            receipt: stellar_agent_core::hex::encode(&signed),
        },
        Some(10),
    )?;
    recorder.transition(
        handle.id(),
        Some(1),
        OperationState::SentOutcomeUnknown,
        &TransitionEvidence::default(),
    )?;
    recorder.record_evidence(
        handle.id(),
        1,
        &EvidenceInput {
            sequence_released: Some(SequenceReleaseInput {
                primary_ledger: 300,
                witness_ledger: 300,
                min_close_time_ms: now,
            }),
            ..EvidenceInput::default()
        },
    )?;
    let attempt = OperationStatus::new(store, profile)
        .outcome_snapshot(Some(&tx_hash))?
        .pop()
        .ok_or_else(|| invalid("the fixture attempt is not decidable".to_owned()))?;
    let coverage = |last_ledger| EndpointCoverage {
        first_ledger: 10,
        last_ledger,
        latest_ledger: last_ledger,
        oldest_ledger: 1,
    };
    let decision = CheckedRecoveryDecision::new(
        &attempt,
        [0xd1; 32],
        (130, 131),
        DecidedTransition::NotIncluded(NotIncludedProof::AccountSequence {
            primary: coverage(140),
            witness: coverage(141),
        }),
        attempt.recovery.clone(),
    )
    .ok_or_else(|| invalid("the fixture decision is refused".to_owned()))?;
    let commit = recorder.commit_decision(&decision)?;
    recorder.acknowledge_projection(handle.id(), 1, commit)?;
    let receipt_error =
        |error: stellar_agent_core::profile::receipt::ReceiptStoreError| invalid(error.to_string());
    let envelope_hash = stellar_agent_core::hex::encode(&signed);
    let claimed = receipts
        .begin_submission_with_approval(
            stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
            &envelope_hash,
            &stellar_agent_core::hex::encode(&tx_hash),
            "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
            sequence,
            0,
            1,
            Some(nonce),
        )
        .map_err(receipt_error)?;
    if !matches!(
        claimed,
        stellar_agent_core::profile::receipt::BeginSubmissionOutcome::Recorded
    ) {
        return Err(invalid(
            "the fixture receipt claim recorded no new receipt".to_owned(),
        ));
    }
    receipts
        .mark_submitted(&envelope_hash)
        .map_err(receipt_error)?;
    Ok(handle)
}

#[cfg(test)]
pub(crate) mod driver_tests;

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test assertions"
    )]

    use super::super::operations::OperationState;
    use super::super::operations::tests::{Fx, unknown_named};
    #[cfg(feature = "mainnet-write")]
    use super::super::operations::tests::{Sink, unknown_with};
    use super::*;
    use serde_json::json;
    use stellar_agent_core::audit_log::schema::EventKind;
    use stellar_agent_test_support::{EchoIdResponder, rpc_request_count};
    use wiremock::matchers::{body_partial_json, method};
    use wiremock::{Mock, MockServer};

    const NOW: u64 = 1_800_000_000_000;

    thread_local! {
        static EVALUATIONS: std::cell::RefCell<Option<Vec<Evaluated>>> = const { std::cell::RefCell::new(None) };
    }

    pub(super) fn capture_evaluation(e: &Evaluated) {
        EVALUATIONS.with_borrow_mut(|slot| {
            if let Some(rows) = slot {
                rows.push(Evaluated {
                    attempt: e.attempt.clone(),
                    input: e.input.clone(),
                    decision: e.decision.clone(),
                    stop: e.stop.clone(),
                });
            }
        });
    }

    async fn public_outcomes_on(
        fx: &Fx,
        pair: &EndpointPair<'_>,
    ) -> Result<
        (
            Vec<Evaluated>,
            Option<WindowObservation>,
            RecoveryRequests,
            Option<RecoveryFailure>,
        ),
        RecoveryError,
    > {
        let writer = crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
        public_outcomes_with_writer(fx, pair, &writer).await
    }

    async fn public_outcomes_with_writer(
        fx: &Fx,
        pair: &EndpointPair<'_>,
        writer: &Arc<Mutex<AuditWriter>>,
    ) -> Result<
        (
            Vec<Evaluated>,
            Option<WindowObservation>,
            RecoveryRequests,
            Option<RecoveryFailure>,
        ),
        RecoveryError,
    > {
        EVALUATIONS.with_borrow_mut(|slot| *slot = Some(Vec::new()));
        let result = recover_outcomes(
            &fx.store,
            &fx.profile,
            EndpointPair::from_clients(pair.primary, pair.oracle),
            writer,
            None,
        )
        .await;
        let rows = EVALUATIONS.with_borrow_mut(|slot| slot.take().unwrap());
        let report = result?;
        Ok((rows, None, report.requests, report.missing))
    }

    async fn public_outcomes_fixture(
        pair: &EndpointPair<'_>,
        attempts: &[RecoveryAttempt],
        now: u64,
    ) -> Result<
        (
            Vec<Evaluated>,
            Option<WindowObservation>,
            RecoveryRequests,
            Option<RecoveryFailure>,
        ),
        RecoveryError,
    > {
        let mut fx = Fx::new();
        fx.clock.set(now);
        for (n, template) in attempts.iter().enumerate() {
            let ExposureIdentity::Classic { max_time, .. } = template.exposure else {
                panic!("classic")
            };
            let id = super::super::operations::tests::unknown_with(
                &mut fx,
                u8::try_from(n + 1).unwrap(),
                max_time,
                vec![],
            )
            .id();
            fx.recorder().record_evidence(
                id,
                1,
                &EvidenceInput {
                    recovery: Some(template.recovery.clone()),
                    sequence_released: template.sequence_release,
                    ..EvidenceInput::default()
                },
            )?;
            fx.rewrite(|wire| {
                let record = wire
                    .operations
                    .as_mut()
                    .unwrap()
                    .records
                    .iter_mut()
                    .find(|r| r.id == id)
                    .unwrap();
                let attempt = &mut record.attempts[0];
                attempt.exposure.as_mut().unwrap().identity = template.exposure.clone();
                attempt.pre_exposure_ledger = template.pre_exposure_ledger;
                let auth_id = attempt.authorization_id;
                if let Some(source) = &template.account {
                    attempt.exposure.as_mut().unwrap().source = Some(source.clone());
                    let ExposureIdentity::Classic {
                        envelope_sha256,
                        tx_hash: exp_tx_hash,
                        sequence: exp_sequence,
                        ..
                    } = template.exposure
                    else {
                        panic!("classic")
                    };
                    let auth = wire
                        .authorizations
                        .iter_mut()
                        .find(|a| a.id == auth_id)
                        .unwrap();
                    let super::super::DomainBinding::Transaction {
                        source: stored,
                        sequence: stored_sequence,
                        tx_hash: stored_tx_hash,
                        ..
                    } = &mut auth.binding
                    else {
                        panic!("classic")
                    };
                    *stored = source.clone();
                    *stored_sequence = exp_sequence;
                    *stored_tx_hash = exp_tx_hash;
                    auth.content_digest = auth.binding.content_digest();
                    if let Some(super::super::ledger::ConsumptionBinding::Transaction(consumed)) =
                        &mut auth.consumption
                    {
                        consumed.source = source.clone();
                        consumed.sequence = exp_sequence;
                        consumed.tx_hash = exp_tx_hash;
                        consumed.envelope_hash = envelope_sha256;
                    }
                } else {
                    wire.authorizations.retain(|a| a.id != auth_id);
                }
            });
        }
        public_outcomes_on(&fx, pair).await
    }

    fn attempt(max_time: u64) -> RecoveryAttempt {
        RecoveryAttempt {
            operation_id: OperationId::from_bytes([1; 16]),
            attempt_index: 1,
            exposure: ExposureIdentity::Classic {
                envelope_sha256: [2; 32],
                tx_hash: [3; 32],
                sequence: 7,
                max_time,
                receipt: "02".repeat(32),
            },
            started_at_ms: NOW - 100_000,
            send_by_ms: NOW - 1,
            pre_exposure_ledger: Some(1),
            recovery: RecoveryUpdate::default(),
            recovery_run: None,
            sequence_released: false,
            reservation_present: false,
            generation: 1,
            account: None,
            sequence_release: None,
        }
    }

    fn page(start: u32, count: u32, latest: u32, close: u64) -> GetLedgersResponse {
        serde_json::from_value(page_json(start, count, latest, close)).unwrap()
    }

    fn page_json(start: u32, count: u32, latest: u32, close: u64) -> serde_json::Value {
        json!({
            "latestLedger": latest, "latestLedgerCloseTime": close.to_string(),
            "oldestLedger": 1, "oldestLedgerCloseTime": 1, "cursor": latest.to_string(),
            "ledgers": (start..start + count).map(|sequence| json!({
                "sequence": sequence, "ledgerCloseTime": close.to_string(),
                "hash": "00".repeat(32), "headerXdr": "", "metadataXdr": "",
            })).collect::<Vec<_>>(),
        })
    }

    fn deciding(ledger: u32, close: u64, max_time: u64) -> Scan {
        scan_page(&page(ledger, 1, ledger, close), ledger, max_time).unwrap()
    }

    /// Success confirms every record with its amount and time. Failure keeps
    /// every count, debits the native record by the agreed fee at the agreed
    /// close time and zeroes the other amount. Both write a settled row at
    /// the inclusion ledger and keep the stored observation's clock out.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_success_keeps_debit_and_failure_keeps_only_fee_and_counts() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::operations::tests::{agreed, bucket_rows, decide, decided_attempt};
        use super::super::store::RecordStatus;
        let mut fx = Fx::new();
        let (success, one) = decided_attempt(&mut fx, 1);
        let (failure, _) = decided_attempt(&mut fx, 2);
        let one = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&[1 ^ 0x80; 32]))
            .unwrap()
            .pop()
            .unwrap_or(one);
        fx.clock.set(NOW);
        fx.recorder()
            .commit_decision(&decide(
                &one,
                DecidedTransition::Succeeded(agreed(1, "SUCCESS")),
            ))
            .unwrap();
        let two = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&[2 ^ 0x80; 32]))
            .unwrap()
            .pop()
            .unwrap();
        let outcome = agreed(2, "FAILED");
        let close_ms = outcome.created_at * 1_000;
        fx.recorder()
            .commit_decision(&decide(
                &two,
                DecidedTransition::Failed {
                    outcome,
                    fee_charged: 100,
                },
            ))
            .unwrap();
        let t0 = one.started_at_ms;
        assert_eq!(
            bucket_rows(&fx, 1),
            vec![
                ("native".to_owned(), RecordStatus::Confirmed, 25, t0),
                ("usdc".to_owned(), RecordStatus::Confirmed, 40, t0),
            ]
        );
        assert_eq!(
            bucket_rows(&fx, 2),
            vec![
                ("native".to_owned(), RecordStatus::Confirmed, 100, close_ms),
                ("usdc".to_owned(), RecordStatus::Confirmed, 0, close_ms),
            ]
        );
        assert_ne!(close_ms, NOW);
        for (handle, state) in [
            (&success, OperationState::Succeeded),
            (&failure, OperationState::Failed),
        ] {
            let record = fx.record(handle.id());
            assert_eq!(record.state, state);
            assert_eq!(
                record.attempts[0].recovery.as_ref().unwrap().disagreements,
                0
            );
            let auth = fx
                .wire()
                .authorizations
                .into_iter()
                .find(|auth| auth.id == record.attempts[0].authorization_id)
                .unwrap();
            let row = auth.native_release.unwrap();
            assert_eq!(row.class, super::super::operations::ReleaseClass::Settled);
            assert_eq!(
                row.bound,
                super::super::operations::ReleaseBound::Ledger(120)
            );
            assert_eq!(row.observed_ledger, Some(131));
        }
    }

    /// Both non-inclusion proofs release every record of the reservation
    /// and write a `proved_unspent` row released `Always`. They leave no
    /// native amount counted and name the evidenced release code on the
    /// audit row.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_non_inclusion_releases_all_holds_and_native_amounts() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::operations::tests::{
            bucket_rows, decide, decided_attempt, not_included_proof,
        };
        use super::super::operations::{EndpointCoverage, ReleaseBound, ReleaseClass};
        let history = NotIncludedProof::CompleteHistory {
            primary: EndpointCoverage {
                first_ledger: 10,
                last_ledger: 140,
                latest_ledger: 140,
                oldest_ledger: 5,
            },
            witness: EndpointCoverage {
                first_ledger: 10,
                last_ledger: 141,
                latest_ledger: 141,
                oldest_ledger: 5,
            },
        };
        for proof in [not_included_proof(), history] {
            let mut fx = Fx::new();
            let (handle, attempt) = decided_attempt(&mut fx, 1);
            let status = OperationStatus::new(&fx.store, &fx.profile);
            assert_eq!(status.native_reserved_stroops(None).unwrap(), 125);
            assert_eq!(bucket_rows(&fx, 1).len(), 2);
            let commit = fx
                .recorder()
                .commit_decision(&decide(&attempt, DecidedTransition::NotIncluded(proof)))
                .unwrap();
            assert!(bucket_rows(&fx, 1).is_empty(), "{proof:?}");
            let record = fx.record(handle.id());
            assert_eq!(record.state, OperationState::NotIncluded);
            assert_eq!(record.attempts[0].not_included, Some(proof));
            let auth = fx
                .wire()
                .authorizations
                .into_iter()
                .find(|auth| auth.id == record.attempts[0].authorization_id)
                .unwrap();
            let row = auth.native_release.unwrap();
            assert_eq!(
                (row.class, row.bound, row.commit_id),
                (ReleaseClass::ProvedUnspent, ReleaseBound::Always, commit)
            );
            let status = OperationStatus::new(&fx.store, &fx.profile);
            assert_eq!(status.native_reserved_stroops(None).unwrap(), 0);
            let EventKind::OperationTransition { release_code, .. } =
                &fx.sink.entries.last().unwrap().event_kind
            else {
                panic!("a transition row");
            };
            assert_eq!(
                release_code.as_deref(),
                Some(
                    stellar_agent_core::profile::receipt::ReleaseEvidence::ReleasedOnEvidence
                        .code()
                )
            );
        }
    }

    /// A classic envelope with fee cap `fee`, as base64 XDR.
    pub(super) fn envelope_text(fee: u32) -> String {
        use stellar_xdr::WriteXdr;
        stellar_xdr::TransactionEnvelope::Tx(stellar_xdr::TransactionV1Envelope {
            tx: stellar_xdr::Transaction {
                source_account: stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256([1; 32])),
                fee,
                seq_num: stellar_xdr::SequenceNumber(7),
                cond: stellar_xdr::Preconditions::None,
                memo: stellar_xdr::Memo::None,
                operations: stellar_xdr::VecM::default(),
                ext: stellar_xdr::TransactionExt::V0,
            },
            signatures: stellar_xdr::VecM::default(),
        })
        .to_xdr_base64(stellar_xdr::Limits::none())
        .unwrap()
    }

    /// A transaction result charging `fee`, successful or failed.
    pub(super) fn result_text(success: bool, fee: i64) -> String {
        use stellar_xdr::WriteXdr;
        stellar_xdr::TransactionResult {
            fee_charged: fee,
            result: if success {
                stellar_xdr::TransactionResultResult::TxSuccess(stellar_xdr::VecM::default())
            } else {
                stellar_xdr::TransactionResultResult::TxFailed(stellar_xdr::VecM::default())
            },
            ext: stellar_xdr::TransactionResultExt::V0,
        }
        .to_xdr_base64(stellar_xdr::Limits::none())
        .unwrap()
    }

    const CAP: u32 = 100;

    /// An exposed attempt of the fee-100 envelope, released at ledger 50
    /// on both endpoints when `released`, with `max_time` 10 and sequence 7.
    fn exposed(released: bool) -> RecoveryAttempt {
        let mut attempt = attempt(10);
        if let ExposureIdentity::Classic {
            envelope_sha256, ..
        } = &mut attempt.exposure
        {
            *envelope_sha256 = Sha256::digest(envelope_text(CAP)).into();
        }
        attempt.pre_exposure_ledger = Some(20);
        attempt.sequence_release = released.then_some(SequenceReleaseInput {
            primary_ledger: 50,
            witness_ledger: 50,
            min_close_time_ms: 11_000,
        });
        attempt.sequence_released = released;
        attempt
    }

    fn included(status: &str, result: String) -> OutcomeAnswer {
        OutcomeAnswer {
            status: Some(status.to_owned()),
            ledger: Some(40),
            created_at: Some(1_000),
            tx_hash: Some("03".repeat(32)),
            envelope_xdr: Some(envelope_text(CAP)),
            result_xdr: Some(result),
            latest_ledger: Some(60),
            oldest_ledger: Some(5),
            time_defect: None,
        }
    }

    /// A pending submission whose envelope carries an `Address` entry, the form
    /// a new plan refuses, settles from matching endpoint evidence.
    #[test]
    fn recovery_settles_a_pending_envelope_with_an_address_entry() {
        use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;
        use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope};
        let signed = SignedTestEnvelope::builder([1; 32])
            .sequence(7)
            .time_bounds(0, 10)
            .invoke_host_function(crate::signed_intent::test_helpers::address_form_invocation())
            .build();
        let envelope =
            TransactionEnvelope::from_xdr_base64(signed.envelope_xdr(), Limits::none()).unwrap();
        assert_eq!(
            crate::BindFacts::from_envelope(
                &envelope,
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE
            )
            .unwrap_err(),
            "auth_subjects"
        );
        let envelope_sha256 = Sha256::digest(signed.envelope_xdr()).into();
        let mut attempt = exposed(false);
        attempt.exposure = ExposureIdentity::Classic {
            envelope_sha256,
            tx_hash: stellar_agent_core::hex::decode_lower_hex32(signed.tx_hash_hex()).unwrap(),
            sequence: 7,
            max_time: 10,
            receipt: stellar_agent_core::hex::encode(&envelope_sha256),
        };
        let answer = OutcomeAnswer {
            tx_hash: Some(signed.tx_hash_hex().to_owned()),
            envelope_xdr: Some(signed.envelope_xdr().to_owned()),
            ..included("SUCCESS", result_text(true, 50))
        };
        assert!(matches!(
            classify_outcome(&attempt, &[answer.clone(), answer]),
            OutcomeClass::Decided(DecidedTransition::Succeeded(_))
        ));
    }

    #[test]
    fn claimed_pair_inclusion_requires_unsigned_identity() {
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_xdr::{ReadXdr, WriteXdr};
        for chain in [Caip2::Mainnet, Caip2::Testnet] {
            let unsigned = envelope_text(CAP);
            let mut envelope = stellar_xdr::TransactionEnvelope::from_xdr_base64(
                &unsigned,
                stellar_xdr::Limits::none(),
            )
            .unwrap();
            let (digest, source, sequence, max_time) =
                crate::operation_entry::recovered_unsigned_identity(&envelope).unwrap();
            let hash =
                crate::submit::compute_local_tx_hash_hex(&envelope, chain.network_passphrase())
                    .unwrap();
            let tx_hash = stellar_agent_core::hex::decode_hex32(&hash).unwrap();
            if let stellar_xdr::TransactionEnvelope::Tx(tx) = &mut envelope {
                tx.signatures = vec![stellar_xdr::DecoratedSignature {
                    hint: stellar_xdr::SignatureHint([1; 4]),
                    signature: stellar_xdr::Signature(vec![2; 64].try_into().unwrap()),
                }]
                .try_into()
                .unwrap();
            }
            let signed = envelope.to_xdr_base64(stellar_xdr::Limits::none()).unwrap();
            let binding = super::super::ledger::DomainBinding::Transaction {
                unsigned_envelope_sha256: digest,
                tx_hash,
                source,
                sequence,
                max_time: Some(max_time),
            };
            for success in [true, false] {
                let mut answer = included(
                    if success { "SUCCESS" } else { "FAILED" },
                    result_text(success, 70),
                );
                answer.tx_hash = Some(hash.clone());
                answer.envelope_xdr = Some(signed.clone());
                let answers = [answer.clone(), answer];
                assert!(matches!(
                    classify_outcome_identity(tx_hash, None, Some((chain, &binding)), &answers),
                    OutcomeClass::Decided(_)
                ));
                let other = if chain.is_mainnet() {
                    Caip2::Testnet
                } else {
                    Caip2::Mainnet
                };
                assert!(matches!(
                    classify_outcome_identity(tx_hash, None, Some((other, &binding)), &answers),
                    OutcomeClass::Disagreement(_)
                ));
                assert!(matches!(
                    classify_outcome_identity(tx_hash, None, None, &answers),
                    OutcomeClass::Pending(_)
                ));
                for coordinate in 0..6 {
                    let mut wrong = binding.clone();
                    let super::super::ledger::DomainBinding::Transaction {
                        unsigned_envelope_sha256,
                        tx_hash,
                        source,
                        sequence,
                        max_time,
                    } = &mut wrong
                    else {
                        unreachable!()
                    };
                    match coordinate {
                        0 => *unsigned_envelope_sha256 = [9; 32],
                        1 => *tx_hash = [9; 32],
                        2 => *source = "another account".to_owned(),
                        3 => *sequence += 1,
                        4 => *max_time = Some(1),
                        _ => *max_time = None,
                    }
                    assert!(
                        matches!(
                            classify_outcome_identity(
                                stellar_agent_core::hex::decode_hex32(&hash).unwrap(),
                                None,
                                Some((chain, &wrong)),
                                &answers
                            ),
                            OutcomeClass::Disagreement(_)
                        ),
                        "coordinate {coordinate}"
                    );
                }
                assert!(!matches!(
                    classify_outcome_identity(
                        tx_hash,
                        None,
                        Some((chain, &binding)),
                        &[answers[0].clone(), absent(1, 60)]
                    ),
                    OutcomeClass::Decided(_)
                ));
            }
        }
    }

    fn absent(oldest: u32, latest: u32) -> OutcomeAnswer {
        OutcomeAnswer {
            status: Some("NOT_FOUND".to_owned()),
            latest_ledger: Some(latest),
            oldest_ledger: Some(oldest),
            ..OutcomeAnswer::default()
        }
    }

    fn accounts(left: i64, right: i64, ledgers: (u32, u32)) -> AccountRead {
        Ok([
            AccountAnswer {
                sequence: Some(left),
                latest_ledger: Some(ledgers.0),
            },
            AccountAnswer {
                sequence: Some(right),
                latest_ledger: Some(ledgers.1),
            },
        ])
    }

    /// Each mismatch between otherwise agreeing inclusions disagrees with its
    /// own detail, counts once, and releases neither outcome nor sequence.
    #[test]
    fn recovery_outcome_rejects_each_mismatch() {
        let attempt = exposed(false);
        let good = included("SUCCESS", result_text(true, 50));
        assert!(matches!(
            classify_outcome(&attempt, &[good.clone(), good.clone()]),
            OutcomeClass::Decided(DecidedTransition::Succeeded(_))
        ));
        type Change = fn(&mut OutcomeAnswer);
        let cases: Vec<(Change, &str)> = vec![
            (
                |answer| {
                    answer.status = Some("FAILED".to_owned());
                    answer.result_xdr = Some(result_text(false, 50));
                },
                STATUS_MISMATCH,
            ),
            (|answer| answer.ledger = Some(41), LEDGER_MISMATCH),
            (
                |answer| answer.created_at = Some(1_001),
                CLOSE_TIME_MISMATCH,
            ),
            (
                |answer| answer.tx_hash = Some("04".repeat(32)),
                HASH_MISMATCH,
            ),
            (
                |answer| answer.envelope_xdr = Some(envelope_text(CAP + 1)),
                ENVELOPE_MISMATCH,
            ),
            (
                |answer| answer.result_xdr = Some(result_text(true, 51)),
                RESULT_MISMATCH,
            ),
        ];
        let release = deciding(7, 11, 10);
        for (change, detail) in cases {
            let mut oracle = good.clone();
            change(&mut oracle);
            let answers = [good.clone(), oracle];
            assert_eq!(
                classify_outcome(&attempt, &answers),
                OutcomeClass::Disagreement(detail)
            );
            let mut counted = attempt.clone();
            counted.recovery.disagreements = 254;
            let evaluated = evaluate_outcome(
                &counted,
                Some(answers),
                (Some(&release), Some(&release)),
                None,
                (Some(60), Some(60)),
                NOW,
                "pending",
                None,
            )
            .unwrap();
            assert!(evaluated.decision.is_none(), "{detail}");
            assert!(evaluated.input.sequence_released.is_none(), "{detail}");
            let update = evaluated.input.recovery.unwrap();
            assert_eq!(update.disagreements, 255, "{detail}");
            assert_eq!(update.diagnostic.as_deref(), Some(detail));
        }
        // Another envelope agreed on by both endpoints closes nothing.
        let mut other = good.clone();
        other.envelope_xdr = Some(envelope_text(CAP + 1));
        assert_eq!(
            classify_outcome(&attempt, &[other.clone(), other]),
            OutcomeClass::Disagreement(ENVELOPE_MISMATCH)
        );
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn zero_inclusion_ledger_keeps_recovery_pending() {
        use super::super::ledger::{DomainBinding, NativeReservation};
        use super::super::operations::{
            AttemptAuthorization, AttemptEnvelope, AttemptRequest, BusinessId, IntentSlot,
            OpenRequest, OperationKind, OperationTool, ReleaseBound, ReleaseClass,
            TransitionEvidence,
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let max_time = NOW / 1_000 + 60;
        let (source, unsigned, unsigned_sha, signed_sha, tx_hash, signed) =
            build_classic_pair([0x68; 32], 7, max_time, CAP);
        for (status, success, state) in [
            ("SUCCESS", true, OperationState::Succeeded),
            ("FAILED", false, OperationState::Failed),
        ] {
            for ledger in [0, 120, 121] {
                let mut fx = Fx::new();
                let handle = fx.open_new(&OpenRequest {
                    business_id: Some(BusinessId::parse("zero-inclusion-ledger").unwrap()),
                    tool: OperationTool::CliPay,
                    kind: OperationKind::Pay,
                    intent: IntentSlot::Envelope {
                        unsigned_envelope_sha256: unsigned_sha,
                        intent_digest: unsigned_sha,
                        max_time,
                    },
                    envelope_xdr: Some(unsigned.clone()),
                    prepared_decision: Some(json!({"decision": "allow"})),
                    rule_ttl_ms: None,
                });
                let mut mint = fx.operation_mint_request(
                    &handle,
                    DomainBinding::Transaction {
                        unsigned_envelope_sha256: unsigned_sha,
                        tx_hash,
                        source: source.clone(),
                        sequence: 7,
                        max_time: Some(max_time),
                    },
                    fx.policy(),
                    vec![],
                );
                mint.native_reservation = Some(NativeReservation {
                    debit_stroops: 25,
                    fee_stroops: 100,
                });
                let started = fx
                    .recorder()
                    .begin_attempt(
                        &handle,
                        &AttemptRequest {
                            envelope: Some(AttemptEnvelope {
                                xdr: unsigned.clone(),
                                unsigned_envelope_sha256: unsigned_sha,
                            }),
                            authorization: AttemptAuthorization::Mint(Box::new(mint.clone())),
                            send_by_ms: max_time * 1_000,
                        },
                    )
                    .unwrap();
                fx.claim(&mint, started.minted.as_ref().unwrap());
                fx.recorder()
                    .expose(
                        handle.id(),
                        1,
                        &ExposureIdentity::Classic {
                            envelope_sha256: signed_sha,
                            tx_hash,
                            sequence: 7,
                            max_time,
                            receipt: stellar_agent_core::hex::encode(&signed_sha),
                        },
                        Some(10),
                    )
                    .unwrap();
                fx.recorder()
                    .transition(
                        handle.id(),
                        Some(1),
                        OperationState::SentOutcomeUnknown,
                        &TransitionEvidence::default(),
                    )
                    .unwrap();
                let attempt = OperationStatus::new(&fx.store, &fx.profile)
                    .outcome_snapshot(None)
                    .unwrap()
                    .pop()
                    .unwrap();
                let body = json!({
                    "status": status,
                    "ledger": ledger,
                    "createdAt": NOW / 1_000,
                    "txHash": stellar_agent_core::hex::encode(&tx_hash),
                    "envelopeXdr": signed,
                    "resultXdr": result_text(success, 50),
                    "latestLedger": 130,
                    "oldestLedger": 1,
                });
                let answers =
                    std::array::from_fn(|_| OutcomeAnswer::from_observed(&observed(body.clone())));
                if ledger == 0 {
                    assert_eq!(
                        classify_outcome(&attempt, &answers),
                        OutcomeClass::Pending("missing_field"),
                        "{status}"
                    );
                }
                let evaluated = evaluate_outcome(
                    &attempt,
                    Some(answers),
                    (None, None),
                    None,
                    (Some(130), Some(130)),
                    NOW,
                    "pending",
                    None,
                )
                .unwrap();
                if ledger == 0 {
                    fx.recorder()
                        .record_evidence(handle.id(), 1, &evaluated.input)
                        .unwrap();
                    assert!(evaluated.decision.is_none(), "{status}");
                    assert!(evaluated.input.sequence_released.is_none(), "{status}");
                    assert_eq!(
                        evaluated.input.recovery.unwrap().diagnostic.as_deref(),
                        Some("missing_field"),
                        "{status}"
                    );
                } else {
                    let (transition, digest, ledgers) = evaluated.decision.unwrap();
                    let decision = CheckedRecoveryDecision::new(
                        &attempt,
                        digest,
                        ledgers,
                        transition,
                        evaluated.input.recovery.unwrap(),
                    )
                    .unwrap();
                    fx.recorder().commit_decision(&decision).unwrap();
                }
                let record = fx.record(handle.id());
                let release = fx
                    .wire()
                    .authorizations
                    .into_iter()
                    .find(|auth| auth.id == started.authorization_id)
                    .unwrap()
                    .native_release;
                if ledger == 0 {
                    assert_eq!(record.state, OperationState::SentOutcomeUnknown);
                    assert!(record.attempts[0].decision.is_none());
                    assert_eq!(record.result.and_then(|result| result.ledger), None);
                    assert!(release.is_none());
                } else {
                    assert_eq!(record.state, state);
                    assert_eq!(record.result.unwrap().ledger, Some(ledger));
                    let release = release.unwrap();
                    assert_eq!(release.class, ReleaseClass::Settled);
                    assert_eq!(release.bound, ReleaseBound::Ledger(ledger));
                }
            }
        }
    }

    /// Malformed XDR, a status its result contradicts, and fees outside
    /// zero and the cap never settle; zero and the cap themselves settle.
    #[test]
    fn recovery_invalid_result_or_fee_never_settles() {
        let attempt = exposed(false);
        let pair = |answer: OutcomeAnswer| [answer.clone(), answer];
        let mut bad_result = included("SUCCESS", "AAAA".to_owned());
        assert_eq!(
            classify_outcome(&attempt, &pair(bad_result.clone())),
            OutcomeClass::Disagreement(XDR_MALFORMED)
        );
        bad_result.result_xdr = Some("not base64".to_owned());
        assert_eq!(
            classify_outcome(&attempt, &pair(bad_result)),
            OutcomeClass::Disagreement(XDR_MALFORMED)
        );
        for (status, success) in [("SUCCESS", false), ("FAILED", true)] {
            assert_eq!(
                classify_outcome(&attempt, &pair(included(status, result_text(success, 5)))),
                OutcomeClass::Disagreement(STATUS_RESULT_MISMATCH)
            );
        }
        for fee in [-1, i64::from(CAP) + 1] {
            assert_eq!(
                classify_outcome(&attempt, &pair(included("FAILED", result_text(false, fee)))),
                OutcomeClass::Disagreement(FEE_INVALID),
                "{fee}"
            );
        }
        for fee in [0, i64::from(CAP)] {
            match classify_outcome(&attempt, &pair(included("FAILED", result_text(false, fee)))) {
                OutcomeClass::Decided(DecidedTransition::Failed {
                    outcome,
                    fee_charged,
                }) => {
                    assert_eq!(fee_charged, fee);
                    assert_eq!(outcome.ledger, 40);
                    assert_eq!(outcome.created_at, 1_000);
                }
                other => panic!("{fee}: {other:?}"),
            }
        }
    }

    /// One transition per pass, outcome first, then the sequence release,
    /// then non-inclusion; a disagreement blocks the release.
    #[test]
    fn recovery_pass_selects_one_transition_in_outcome_sequence_non_inclusion_order() {
        let release = SequenceReleaseInput {
            primary_ledger: 50,
            witness_ledger: 50,
            min_close_time_ms: 11_000,
        };
        let good = included("SUCCESS", result_text(true, 50));
        let unreleased = exposed(false);
        assert!(matches!(
            observe(
                &unreleased,
                Some(&[good.clone(), good.clone()]),
                Some(release),
                None,
                None
            ),
            Observed::Decided(DecidedTransition::Succeeded(_))
        ));
        let gone = [absent(5, 60), absent(5, 61)];
        assert_eq!(
            observe(&unreleased, Some(&gone), Some(release), None, None),
            Observed::SequenceReleased(release)
        );
        let mut late = good.clone();
        late.ledger = Some(41);
        assert_eq!(
            observe(
                &unreleased,
                Some(&[good.clone(), late]),
                Some(release),
                None,
                None
            ),
            Observed::Disagreement(LEDGER_MISMATCH)
        );
        let released = exposed(true);
        let read = accounts(6, 6, (60, 61));
        assert!(matches!(
            observe(&released, Some(&gone), Some(release), Some(&read), None),
            Observed::Decided(DecidedTransition::NotIncluded(
                NotIncludedProof::AccountSequence { .. }
            ))
        ));
        assert!(matches!(
            observe(
                &released,
                Some(&[good.clone(), good]),
                None,
                Some(&read),
                None
            ),
            Observed::Decided(DecidedTransition::Succeeded(_))
        ));
        let evaluated = evaluate_outcome(
            &unreleased,
            Some(gone),
            (Some(&deciding(50, 11, 10)), Some(&deciding(50, 11, 10))),
            None,
            (Some(60), Some(61)),
            NOW,
            "pending",
            None,
        )
        .unwrap();
        assert!(evaluated.decision.is_none());
        assert!(evaluated.input.sequence_released.is_some());
    }

    /// Account non-inclusion needs a recorded release, a positive time
    /// bound, both sequences strictly lower and each endpoint's own expiry
    /// coverage.
    #[test]
    fn recovery_account_non_inclusion_requires_both_lower_sequences_and_expiry_coverage() {
        let gone = [absent(30, 60), absent(30, 61)];
        let released = exposed(true);
        let proof = classify_non_inclusion(&released, &gone, Some(&accounts(6, 6, (50, 51))), None);
        assert!(
            matches!(proof, Ok(NotIncludedProof::AccountSequence { primary, witness })
                if primary.latest_ledger == 50 && witness.latest_ledger == 51),
            "{proof:?}"
        );
        let refused = [
            (exposed(false), accounts(6, 6, (60, 61))),
            (released.clone(), accounts(7, 6, (60, 61))),
            (released.clone(), accounts(6, 7, (60, 61))),
            (released.clone(), accounts(6, 6, (49, 61))),
            (released.clone(), accounts(6, 6, (60, 49))),
        ];
        for (attempt, read) in &refused {
            assert!(
                !matches!(
                    classify_non_inclusion(attempt, &gone, Some(read), None),
                    Ok(NotIncludedProof::AccountSequence { .. })
                ),
                "{read:?}"
            );
        }
        let mut untimed = released.clone();
        if let ExposureIdentity::Classic { max_time, .. } = &mut untimed.exposure {
            *max_time = 0;
        }
        assert!(
            classify_non_inclusion(&untimed, &gone, Some(&accounts(6, 6, (60, 61))), None).is_err()
        );
    }

    /// A regressed account read keeps the attempt pending: no decision, no
    /// disagreement and no fallback to the history branch.
    #[test]
    fn recovery_ledger_regressed_keeps_pending() {
        let released = exposed(true);
        let gone = [absent(5, 60), absent(5, 61)];
        assert!(classify_non_inclusion(&released, &gone, None, None).is_ok());
        let regressed: AccountRead = Err(ACCOUNT_LEDGER_REGRESSED);
        assert_eq!(
            classify_non_inclusion(&released, &gone, Some(&regressed), None),
            Err(ACCOUNT_LEDGER_REGRESSED)
        );
        let mut counted = released.clone();
        counted.recovery.disagreements = 3;
        let evaluated = evaluate_outcome(
            &counted,
            Some(gone),
            (None, None),
            Some(regressed),
            (Some(60), Some(61)),
            NOW,
            "pending",
            None,
        )
        .unwrap();
        assert!(evaluated.decision.is_none());
        let update = evaluated.input.recovery.unwrap();
        assert_eq!(update.disagreements, 3);
        assert_eq!(update.diagnostic.as_deref(), Some(ACCOUNT_LEDGER_REGRESSED));
    }

    /// An account read that succeeds and shows the attempt's sequence used
    /// proves nothing by sequence. The attempt then decides by complete
    /// history on two covered absences, and stays pending without them.
    #[test]
    fn recovery_used_sequence_read_falls_back_to_complete_history() {
        let released = exposed(true);
        let covered = [absent(5, 60), absent(5, 61)];
        let short = [absent(21, 60), absent(5, 61)];
        for read in [
            accounts(7, 7, (60, 61)),
            accounts(6, 7, (60, 61)),
            accounts(8, 6, (60, 61)),
        ] {
            let proof = classify_non_inclusion(&released, &covered, Some(&read), None);
            assert!(
                matches!(&proof, Ok(NotIncludedProof::CompleteHistory { primary, witness })
                    if primary.first_ledger == 20
                        && primary.oldest_ledger == 5
                        && primary.latest_ledger == 60
                        && witness.latest_ledger == 61),
                "{read:?}: {proof:?}"
            );
            assert!(
                matches!(
                    observe(&released, Some(&covered), None, Some(&read), None),
                    Observed::Decided(DecidedTransition::NotIncluded(
                        NotIncludedProof::CompleteHistory { .. }
                    ))
                ),
                "{read:?}"
            );
            assert_eq!(
                classify_non_inclusion(&released, &short, Some(&read), None),
                Err("coverage_pending"),
                "{read:?}"
            );
        }
    }

    /// Complete-history non-inclusion needs two covered absences reaching
    /// back to the pre-exposure ledger and forward to each expiry ledger.
    #[test]
    fn recovery_complete_history_requires_both_transaction_coverages_and_continuity() {
        let released = exposed(true);
        let proof =
            classify_non_inclusion(&released, &[absent(20, 50), absent(19, 51)], None, None);
        assert!(
            matches!(proof, Ok(NotIncludedProof::CompleteHistory { primary, witness })
                if primary.oldest_ledger == 20 && witness.first_ledger == 20),
            "{proof:?}"
        );
        for answers in [
            [absent(21, 60), absent(5, 61)],
            [absent(5, 60), absent(21, 61)],
            [absent(5, 49), absent(5, 61)],
            [absent(5, 60), absent(5, 49)],
            [
                OutcomeAnswer {
                    oldest_ledger: None,
                    ..absent(5, 60)
                },
                absent(5, 61),
            ],
        ] {
            assert!(
                classify_non_inclusion(&released, &answers, None, None).is_err(),
                "{answers:?}"
            );
        }
        let good = [absent(5, 60), absent(5, 61)];
        assert!(classify_non_inclusion(&exposed(false), &good, None, None).is_err());
        let mut no_provenance = released.clone();
        no_provenance.pre_exposure_ledger = None;
        assert!(classify_non_inclusion(&no_provenance, &good, None, None).is_err());
        let mut untimed = released;
        if let ExposureIdentity::Classic { max_time, .. } = &mut untimed.exposure {
            *max_time = 0;
        }
        assert!(classify_non_inclusion(&untimed, &good, None, None).is_err());
    }

    /// Recorded history loss disables complete history across restart and
    /// eviction, and account non-inclusion still decides.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_history_loss_disables_only_complete_history() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let original = stored_attempt(&mut fx);
        let mut input = pending(&original, NOW, "evidence_pending", "history");
        if let Some(update) = &mut input.recovery {
            update.history_incomplete = true;
        }
        input.expected_attempt = Some(original.clone());
        fx.recorder()
            .record_evidence(original.operation_id, original.attempt_index, &input)
            .unwrap();
        let mut clear = pending(&original, NOW, "evidence_pending", "later");
        if let Some(update) = &mut clear.recovery {
            update.history_incomplete = false;
        }
        fx.recorder()
            .record_evidence(original.operation_id, original.attempt_index, &clear)
            .unwrap();
        let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
        let stored = OperationStatus::new(&reopened, &fx.profile)
            .outcome_snapshot(None)
            .unwrap()
            .remove(0);
        assert!(stored.recovery.history_incomplete);
        let mut released = exposed(true);
        released.recovery = stored.recovery;
        let good = [absent(5, 60), absent(5, 61)];
        assert!(classify_non_inclusion(&released, &good, None, None).is_err());
        assert!(matches!(
            classify_non_inclusion(&released, &good, Some(&accounts(6, 6, (60, 61))), None),
            Ok(NotIncludedProof::AccountSequence { .. })
        ));
    }

    fn observed(answer: impl Into<serde_json::Value>) -> crate::ObservedTransaction {
        crate::ObservedTransaction::from_json(&answer.into()).unwrap()
    }

    const PRIMARY_CANONICAL: &str = r#"{"status":"SUCCESS","ledger":120,"created_at":1700000000,"tx_hash":"AB07","envelope_xdr":"AAAA+/==","result_xdr":"AAAB","latest_ledger":130,"oldest_ledger":10}"#;
    const ABSENT_CANONICAL: &str = r#"{"status":"NOT_FOUND","ledger":null,"created_at":null,"tx_hash":null,"envelope_xdr":null,"result_xdr":null,"latest_ledger":null,"oldest_ledger":null}"#;

    /// Fixed vectors: the canonical bytes keep the field order, raw texts,
    /// JSON integers and explicit nulls, and the digest hashes the ordered
    /// pair. Swapping the pair or the time's encoding changes the digest.
    #[test]
    fn recovery_answer_digest_uses_ordered_raw_fields() {
        let primary = OutcomeAnswer::from_observed(&observed(json!({
            "status": "SUCCESS", "ledger": 120, "createdAt": "1700000000",
            "txHash": "AB07", "envelopeXdr": "AAAA+/==", "resultXdr": "AAAB",
            "latestLedger": 130, "oldestLedger": 10,
        })));
        let numeric_time = OutcomeAnswer::from_observed(&observed(json!({
            "status": "SUCCESS", "ledger": 120, "createdAt": 1_700_000_000_u64,
            "txHash": "AB07", "envelopeXdr": "AAAA+/==", "resultXdr": "AAAB",
            "latestLedger": 130, "oldestLedger": 10,
        })));
        assert_eq!(primary, numeric_time);
        let absent = OutcomeAnswer::from_observed(&observed(json!({"status": "NOT_FOUND"})));
        assert_eq!(serde_json::to_string(&primary).unwrap(), PRIMARY_CANONICAL);
        assert_eq!(serde_json::to_string(&absent).unwrap(), ABSENT_CANONICAL);
        let pair = [primary.clone(), absent.clone()];
        assert_eq!(
            serde_json::to_string(&pair).unwrap(),
            format!("[{PRIMARY_CANONICAL},{ABSENT_CANONICAL}]")
        );
        assert_eq!(
            stellar_agent_core::hex::encode(&outcome_digest(&pair).unwrap()),
            "46a7cd3b0a095f42bf61bdd40b8531d77e914e7d3794f6f794b08c61b8774ce1"
        );
        assert_ne!(
            outcome_digest(&[absent.clone(), primary.clone()]).unwrap(),
            outcome_digest(&pair).unwrap()
        );
        let mut normalized = primary.clone();
        normalized.envelope_xdr = Some("AAAA+/".to_owned());
        assert_ne!(
            outcome_digest(&[normalized, absent.clone()]).unwrap(),
            outcome_digest(&pair).unwrap()
        );

        let accounts = [
            AccountAnswer {
                sequence: Some(41),
                latest_ledger: Some(300),
            },
            AccountAnswer::default(),
        ];
        assert_eq!(
            serde_json::to_string(&accounts).unwrap(),
            r#"[{"sequence":41,"latest_ledger":300},{"sequence":null,"latest_ledger":null}]"#
        );
        assert_eq!(
            stellar_agent_core::hex::encode(&account_digest(&accounts).unwrap()),
            "59f9d2ea076db89a3a8c35542aec7a245e6c718c0e75e7edced338c982e4cbba"
        );

        let digest = outcome_digest(&pair).unwrap();
        let row = primary
            .row(EvidenceEndpoint::Primary, digest, Some(999))
            .unwrap();
        assert_eq!(row.observed_ledger, 130);
        let EvidenceAnswer::Outcome {
            envelope_xdr,
            result_xdr,
            created_at,
            ..
        } = &row.answer
        else {
            panic!("an outcome row: {row:?}");
        };
        assert_eq!(
            envelope_xdr.map(|digest| stellar_agent_core::hex::encode(&digest)),
            Some("e640c604417959de2d64dc1f1069a89fc45a678b508fbbc28a19635b94fba897".to_owned())
        );
        assert_eq!(*result_xdr, Some(Sha256::digest("AAAB").into()));
        assert_eq!(*created_at, Some(1_700_000_000));
        let fallback = absent
            .row(EvidenceEndpoint::Witness, digest, Some(140))
            .unwrap();
        assert_eq!(fallback.observed_ledger, 140);
        assert!(
            absent
                .row(EvidenceEndpoint::Witness, digest, None)
                .is_none()
        );
        let account = accounts[1]
            .row(EvidenceEndpoint::Witness, digest, Some(77))
            .unwrap();
        assert_eq!(account.observed_ledger, 77);
    }

    /// The counter rises by one per disagreement, saturates at 255, resets
    /// on concurrence, never suppresses concurrence at zero, and pending
    /// answers leave it. The committed state survives restart, and an
    /// evaluation that is never committed changes nothing.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_counter_and_pass_state_follow_evidence_classification() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let good = included("SUCCESS", result_text(true, 50));
        let mut late = good.clone();
        late.ledger = Some(41);
        let cases = [
            (0, [good.clone(), late.clone()], 1, None),
            (254, [good.clone(), late.clone()], 255, None),
            (255, [good.clone(), late], 255, None),
            (7, [good.clone(), good.clone()], 0, Some(())),
            (0, [good.clone(), good.clone()], 0, Some(())),
            (
                9,
                [
                    OutcomeAnswer {
                        oldest_ledger: None,
                        ..good.clone()
                    },
                    good.clone(),
                ],
                9,
                None,
            ),
        ];
        for (before, answers, after, decided) in cases {
            let mut attempt = exposed(false);
            attempt.recovery.disagreements = before;
            let evaluated = evaluate_outcome(
                &attempt,
                Some(answers),
                (None, None),
                None,
                (Some(60), Some(61)),
                NOW,
                "pending",
                None,
            )
            .unwrap();
            assert_eq!(
                evaluated.input.recovery.as_ref().unwrap().disagreements,
                after,
                "{before}"
            );
            assert_eq!(evaluated.decision.is_some(), decided.is_some(), "{before}");
            assert_eq!(evaluated.input.recovery.unwrap().last_pass_at_ms, Some(NOW));
        }

        let mut fx = Fx::new();
        let original = stored_attempt(&mut fx);
        let mut disagreeing = exposed(false);
        disagreeing.recovery = original.recovery.clone();
        let mut late = good.clone();
        late.ledger = Some(41);
        let mut evaluated = evaluate_outcome(
            &disagreeing,
            Some([good.clone(), late]),
            (None, None),
            None,
            (Some(60), Some(61)),
            NOW,
            "pending",
            None,
        )
        .unwrap();
        evaluated.input.expected_attempt = Some(original.clone());
        evaluated.input.rows.clear();
        fx.recorder()
            .record_evidence(
                original.operation_id,
                original.attempt_index,
                &evaluated.input,
            )
            .unwrap();
        let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
        let stored = OperationStatus::new(&reopened, &fx.profile)
            .outcome_snapshot(None)
            .unwrap()
            .remove(0);
        assert_eq!(stored.recovery.disagreements, 1);
        assert_eq!(
            stored.recovery.last_outcome.as_deref(),
            Some("disagreement")
        );
        assert_eq!(stored.recovery.last_pass_at_ms, Some(NOW));

        let bytes = std::fs::read(fx.store.path()).unwrap();
        let _uncommitted = evaluate_outcome(
            &stored,
            Some([good.clone(), good]),
            (None, None),
            None,
            (Some(60), Some(61)),
            NOW + 1,
            "pending",
            None,
        )
        .unwrap();
        assert_eq!(std::fs::read(fx.store.path()).unwrap(), bytes);
    }

    /// Transaction retention that starts after the pre-exposure ledger sets
    /// the sticky history loss before classification. The flag persists
    /// across restart for an attempt whose sequence release is already
    /// recorded, and complete-history non-inclusion stays undecided.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_transaction_pruning_sets_sticky_history_loss() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::operations::tests::decided_attempt;
        let pruned = [absent(21, 60), absent(5, 61)];
        let evaluated = evaluate_outcome(
            &exposed(true),
            Some(pruned.clone()),
            (None, None),
            None,
            (Some(60), Some(61)),
            NOW,
            "pending",
            None,
        )
        .unwrap();
        assert!(evaluated.decision.is_none());
        assert!(evaluated.input.recovery.unwrap().history_incomplete);

        let mut fx = Fx::new();
        let (_handle, attempt) = decided_attempt(&mut fx, 1);
        assert!(attempt.sequence_release.is_some());
        assert!(!attempt.recovery.history_incomplete);
        let mut retained = pruned;
        for answer in &mut retained {
            answer.oldest_ledger = Some(11);
        }
        let mut evaluated = evaluate_outcome(
            &attempt,
            Some(retained),
            (None, None),
            None,
            (Some(60), Some(61)),
            NOW,
            "pending",
            None,
        )
        .unwrap();
        evaluated.input.expected_attempt = Some(attempt.clone());
        fx.recorder()
            .record_evidence(
                attempt.operation_id,
                attempt.attempt_index,
                &evaluated.input,
            )
            .unwrap();
        let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
        let stored = OperationStatus::new(&reopened, &fx.profile)
            .outcome_snapshot(None)
            .unwrap()
            .remove(0);
        assert!(stored.recovery.history_incomplete);
        assert!(evaluated.decision.is_none());
    }

    /// A pruned transaction answer read from one endpoint persists the
    /// sticky history loss when the other endpoint's read fails.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_partial_pruned_answer_sets_sticky_history_loss() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::operations::tests::decided_attempt;
        let mut fx = Fx::new();
        let (_, attempt) = decided_attempt(&mut fx, 1);
        let answers = [absent(11, 140), OutcomeAnswer::default()];
        // The collector's partial-read path after the witness's transport failure.
        let mut evaluated = evaluate_outcome(
            &attempt,
            None,
            (None, None),
            None,
            (Some(140), Some(141)),
            NOW,
            "endpoint_unreachable",
            None,
        )
        .unwrap();
        evaluated
            .input
            .rows
            .extend(partial_rows(&answers, [true, false], (Some(140), Some(141))).unwrap());
        evaluated.input.expected_attempt = Some(attempt.clone());
        fx.recorder()
            .record_evidence(
                attempt.operation_id,
                attempt.attempt_index,
                &evaluated.input,
            )
            .unwrap();
        let stored = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap()
            .remove(0);
        assert!(
            stored.recovery.history_incomplete,
            "a successfully read pruned transaction answer must persist history loss"
        );
    }

    /// A transport failure of one account read decides nothing, not even a
    /// complete-history non-inclusion, and names the failure.
    #[test]
    fn recovery_account_transport_failure_decides_nothing() {
        let evaluated = evaluate_outcome(
            &exposed(true),
            Some([absent(5, 60), absent(5, 61)]),
            (None, None),
            Some(Err("endpoint_unreachable")),
            (Some(60), Some(61)),
            NOW,
            "endpoint_unreachable",
            None,
        )
        .unwrap();
        assert!(
            evaluated.decision.is_none(),
            "account read transport failure must keep the pass undecided"
        );
        assert_eq!(
            evaluated.input.recovery.unwrap().diagnostic.as_deref(),
            Some("endpoint_unreachable")
        );
    }

    /// The one account answer read beside a failed read keeps its row under
    /// the pair digest; a complete or empty pair yields none.
    #[test]
    fn recovery_partial_account_answer_keeps_its_row() {
        let read = AccountAnswer {
            sequence: Some(6),
            latest_ledger: Some(60),
        };
        let shared = (Some(60), Some(61));
        let rows = partial_account_rows([Err("endpoint_unreachable"), Ok(read)], shared).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].endpoint, EvidenceEndpoint::Witness);
        assert_eq!(
            rows[0].digest,
            account_digest(&[AccountAnswer::default(), read]).unwrap()
        );
        assert_eq!(
            rows[0].answer,
            EvidenceAnswer::Account {
                sequence: Some(6),
                latest_ledger: Some(60),
            }
        );
        assert!(
            partial_account_rows([Ok(read), Ok(read)], shared)
                .unwrap()
                .is_empty()
        );
        assert!(
            partial_account_rows(
                [Err("endpoint_unreachable"), Err("request_allowance")],
                shared
            )
            .unwrap()
            .is_empty()
        );
    }

    /// Commits `transition` after the accounting horizon of attempt 1, with
    /// and without its accounting expiry. Both runs commit to `state` with
    /// equal window totals. The expired rows stay expired, neither charged
    /// again nor released twice.
    fn assert_outcome_after_accounting_expiry(
        label: &str,
        transition: &DecidedTransition,
        state: OperationState,
    ) {
        use super::super::operations::tests::{bucket_rows, decide, decided_attempt, envelope_id};
        use super::super::store::RecordStatus;
        use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, StateKey};
        let mut outcomes = Vec::new();
        {
            for expire in [false, true] {
                let mut fx = Fx::new();
                let (handle, _) = decided_attempt(&mut fx, 1);
                let max_time = NOW / 1_000 + 60;
                fx.rewrite(|wire| {
                    for record in wire
                        .entries
                        .iter_mut()
                        .flat_map(|bucket| &mut bucket.records)
                    {
                        if record.id == envelope_id(1) {
                            record.max_time = max_time;
                        }
                    }
                });
                let after = max_time * 1_000 + 86_400_000 + 1;
                fx.clock.set(after);
                if expire {
                    let hold = fx
                        .store
                        .pending_reservations(&fx.profile)
                        .unwrap()
                        .into_iter()
                        .find(|hold| hold.id == envelope_id(1))
                        .unwrap();
                    assert!(
                        fx.store
                            .expire_accounting(&fx.profile, None, &hold, after)
                            .unwrap()
                            .is_some(),
                        "{label}"
                    );
                }
                let attempt = OperationStatus::new(&fx.store, &fx.profile)
                    .outcome_snapshot(Some(&[1 ^ 0x80; 32]))
                    .unwrap()
                    .pop()
                    .unwrap();
                fx.recorder()
                    .commit_decision(&decide(&attempt, transition.clone()))
                    .unwrap_or_else(|error| panic!("{label}, expired {expire}: {error}"));
                assert_eq!(fx.record(handle.id()).state, state, "{label}");
                let memory = PolicyStateStore::new();
                fx.store.load_into("ops", &fx.profile, &memory).unwrap();
                let totals: Vec<_> = ["native", "usdc"]
                    .into_iter()
                    .map(|bucket| {
                        memory
                            .query_window(&StateKey::new("ops", 1, bucket, 86_400), after)
                            .unwrap()
                    })
                    .collect();
                if expire {
                    let rows = bucket_rows(&fx, 1);
                    assert_eq!(rows.len(), 2, "{label}: no expired row is released twice");
                    assert!(
                        rows.iter()
                            .all(|row| row.1 == RecordStatus::AccountingExpired),
                        "{label}: expired rows stay expired"
                    );
                }
                outcomes.push(totals);
            }
            assert_eq!(outcomes[0], outcomes[1], "{label}");
        }
    }

    /// A success after accounting expiry commits and resurrects no charge.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_success_after_accounting_expiry_commits() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::operations::tests::agreed;
        assert_outcome_after_accounting_expiry(
            "success",
            &DecidedTransition::Succeeded(agreed(1, "SUCCESS")),
            OperationState::Succeeded,
        );
    }

    /// A failure after accounting expiry commits and charges no fee again.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_failure_after_accounting_expiry_commits() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::operations::tests::agreed;
        assert_outcome_after_accounting_expiry(
            "failure",
            &DecidedTransition::Failed {
                outcome: agreed(1, "FAILED"),
                fee_charged: 100,
            },
            OperationState::Failed,
        );
    }

    /// An account non-inclusion after accounting expiry commits and
    /// releases no expired row twice.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_account_non_inclusion_after_accounting_expiry_commits() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::operations::tests::not_included_proof;
        assert_outcome_after_accounting_expiry(
            "account non-inclusion",
            &DecidedTransition::NotIncluded(not_included_proof()),
            OperationState::NotIncluded,
        );
    }

    /// A complete-history non-inclusion after accounting expiry commits and
    /// releases no expired row twice.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_history_non_inclusion_after_accounting_expiry_commits() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::operations::EndpointCoverage;
        let coverage = |latest| EndpointCoverage {
            first_ledger: 10,
            last_ledger: latest,
            latest_ledger: latest,
            oldest_ledger: 5,
        };
        assert_outcome_after_accounting_expiry(
            "history non-inclusion",
            &DecidedTransition::NotIncluded(NotIncludedProof::CompleteHistory {
                primary: coverage(140),
                witness: coverage(141),
            }),
            OperationState::NotIncluded,
        );
    }

    /// An accounting horizon releases only bucket accounting: the classic
    /// outcome stays unknown, the attempt stays selected for recovery, and
    /// its native reservation keeps counting without a release row.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_bucket_horizon_keeps_classic_outcome_and_native_obligation_open() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::operations::tests::{bucket_rows, decided_attempt, envelope_id};
        use super::super::store::RecordStatus;
        let mut fx = Fx::new();
        let (handle, _) = decided_attempt(&mut fx, 1);
        let max_time = NOW / 1_000 + 60;
        fx.rewrite(|wire| {
            for record in wire
                .entries
                .iter_mut()
                .flat_map(|bucket| &mut bucket.records)
            {
                if record.id == envelope_id(1) {
                    record.max_time = max_time;
                }
            }
        });
        let hold = fx
            .store
            .pending_reservations(&fx.profile)
            .unwrap()
            .into_iter()
            .find(|hold| hold.id == envelope_id(1))
            .unwrap();
        let after = max_time * 1_000 + 86_400_000 + 1;
        fx.clock.set(after);
        let settled = fx
            .store
            .expire_accounting(&fx.profile, None, &hold, after)
            .unwrap();
        assert!(settled.is_some());
        assert!(
            bucket_rows(&fx, 1)
                .iter()
                .all(|row| row.1 == RecordStatus::AccountingExpired)
        );
        let record = fx.record(handle.id());
        assert_eq!(record.state, OperationState::SentOutcomeUnknown);
        let status = OperationStatus::new(&fx.store, &fx.profile);
        assert_eq!(status.outcome_snapshot(None).unwrap().len(), 1);
        assert_eq!(status.native_reserved_stroops(None).unwrap(), 125);
        assert!(
            fx.wire()
                .authorizations
                .iter()
                .all(|auth| auth.native_release.is_none())
        );
    }

    /// Raw time capture stays apart from its encoding: negative, malformed,
    /// fractional and absent times keep their codes, and a missing deciding
    /// field is `missing_field`, never a parse failure.
    #[test]
    fn recovery_missing_fields_and_times_keep_their_codes() {
        for (raw, expected) in [
            (None, Ok(None)),
            (Some(json!(null)), Ok(None)),
            (Some(json!(0)), Ok(Some(0))),
            (Some(json!(1_700_000_000_u64)), Ok(Some(1_700_000_000))),
            (Some(json!("1700000000")), Ok(Some(1_700_000_000))),
            (Some(json!(-1)), Err(INVALID_TIME)),
            (Some(json!("-1")), Err(INVALID_TIME)),
            (Some(json!(1.5)), Err(INVALID_TIME)),
            (Some(json!("12a")), Err(INVALID_TIME)),
            (Some(json!("")), Err(INVALID_TIME)),
            (Some(json!("99999999999999999999999")), Err(INVALID_TIME)),
            (Some(json!(true)), Err(INVALID_TIME)),
        ] {
            assert_eq!(canonical_time(raw.as_ref()), expected, "{raw:?}");
        }
        let full = json!({
            "status": "FAILED", "ledger": 120, "createdAt": 1_700_000_000_u64,
            "txHash": "AB07", "envelopeXdr": "AAAA", "resultXdr": "AAAB",
            "latestLedger": 130, "oldestLedger": 10,
        });
        assert_eq!(
            OutcomeAnswer::from_observed(&observed(full.clone())).defect(),
            None
        );
        for field in [
            "status",
            "ledger",
            "createdAt",
            "txHash",
            "envelopeXdr",
            "resultXdr",
            "latestLedger",
            "oldestLedger",
        ] {
            let mut answer = full.clone();
            answer.as_object_mut().unwrap().remove(field);
            assert_eq!(
                OutcomeAnswer::from_observed(&observed(answer)).defect(),
                Some(MISSING_FIELD),
                "{field}"
            );
        }
        for bad in [json!(-5), json!("later"), json!(2.25)] {
            let mut answer = full.clone();
            answer["createdAt"] = bad.clone();
            let canonical = OutcomeAnswer::from_observed(&observed(answer));
            assert_eq!(canonical.defect(), Some(INVALID_TIME), "{bad}");
            assert_eq!(canonical.created_at, None);
            assert!(
                serde_json::to_string(&canonical)
                    .unwrap()
                    .contains(r#""created_at":null"#)
            );
        }
        let uncovered = observed(json!({"status": "NOT_FOUND", "latestLedger": 130}));
        assert_eq!(
            OutcomeAnswer::from_observed(&uncovered).defect(),
            Some(MISSING_FIELD)
        );
        let covered = observed(json!({
            "status": "NOT_FOUND", "latestLedger": 130, "oldestLedger": 10,
        }));
        assert_eq!(OutcomeAnswer::from_observed(&covered).defect(), None);
        let long = "x".repeat(100_000);
        let detail = OutcomeAnswer::from_observed(&observed(json!({"status": long})))
            .defect()
            .unwrap();
        assert!(detail.len() <= 16, "{detail}");
    }

    #[test]
    fn recovery_equal_zero_and_host_clock_expiry_keep_the_sequence() {
        for (max_time, close, now) in [(10, 10, NOW), (0, 11, NOW), (20, 10, u64::MAX)] {
            let scan = deciding(1, close, max_time);
            let input =
                evaluate(&attempt(max_time), Some(&scan), Some(&scan), now, "pending").unwrap();
            assert!(input.sequence_released.is_none());
            assert_eq!(
                input.recovery.unwrap().last_outcome.as_deref(),
                Some("evidence_pending")
            );
        }
    }

    #[test]
    fn recovery_close_time_mismatch_is_disagreement_and_changes_nothing() {
        let mut attempt = attempt(10);
        for counter in [0, 254, 255] {
            attempt.recovery.disagreements = counter;
            let input = evaluate(
                &attempt,
                Some(&deciding(7, 11, 10)),
                Some(&deciding(7, 12, 10)),
                NOW,
                "pending",
            )
            .unwrap();
            assert!(input.sequence_released.is_none());
            assert_eq!(input.rows.len(), 2);
            let recovery = input.recovery.unwrap();
            assert_eq!(recovery.disagreements, counter.saturating_add(1));
            assert_eq!(recovery.last_outcome.as_deref(), Some("disagreement"));
            assert_eq!(recovery.diagnostic.as_deref(), Some("close_time_mismatch"));
        }
    }

    #[test]
    fn recovery_concurrence_resets_the_counter_and_releases_at_zero() {
        for counter in [0, 7] {
            let mut attempt = attempt(10);
            attempt.recovery.disagreements = counter;
            let input = evaluate(
                &attempt,
                Some(&deciding(7, 11, 10)),
                Some(&deciding(7, 11, 10)),
                NOW,
                "pending",
            )
            .unwrap();
            assert_eq!(
                input.sequence_released,
                Some(SequenceReleaseInput {
                    primary_ledger: 7,
                    witness_ledger: 7,
                    min_close_time_ms: 11_000
                })
            );
            assert_eq!(input.recovery.unwrap().disagreements, 0);
        }
    }

    #[test]
    fn recovery_non_disagreement_passes_leave_the_counter() {
        let mut attempt = attempt(10);
        attempt.recovery.disagreements = 7;
        let scan = deciding(7, 10, 10);
        for detail in [
            "expiry_boundary_pending",
            "malformed_history",
            "endpoint_unreachable",
            "stale_observation",
        ] {
            let input = evaluate(&attempt, Some(&scan), None, NOW, detail).unwrap();
            assert!(input.sequence_released.is_none());
            assert_eq!(input.recovery.unwrap().disagreements, 7);
        }
    }

    #[test]
    fn recovery_ledger_answer_canonical_vectors() {
        let answers = [
            LedgerAnswer {
                expiry_ledger: Some(7),
                close_time: Some(10),
                latest_ledger: Some(9),
            },
            LedgerAnswer::default(),
        ];
        assert_eq!(
            serde_json::to_string(&answers).unwrap(),
            r#"[{"expiry_ledger":7,"close_time":10,"latest_ledger":9},{"expiry_ledger":null,"close_time":null,"latest_ledger":null}]"#
        );
        assert_eq!(
            stellar_agent_core::hex::encode(&answer_digest(&answers).unwrap()),
            "ffa0532326f701ffa57b975a57b00a02138e71e59ad2e606d148613b79bbfbd0"
        );
    }

    fn stored_attempt(fx: &mut Fx) -> RecoveryAttempt {
        unknown_named(fx, 1);
        OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap()
            .remove(0)
    }

    fn release_input(attempt: &RecoveryAttempt) -> EvidenceInput {
        evaluate(
            attempt,
            Some(&deciding(7, 11, 10)),
            Some(&deciding(7, 11, 10)),
            NOW,
            "pending",
        )
        .unwrap()
    }

    /// Commits a release with its owned running run for each selected
    /// attempt through the driver's writer, and maps a refusal through the
    /// driver's verified-progress context.
    fn driver_releases(
        recorder: &mut OperationRecorder<'_>,
        status: &OperationStatus<'_>,
        attempts: &[RecoveryAttempt],
    ) -> Result<(), RecoveryError> {
        attempts
            .iter()
            .try_for_each(|attempt| {
                let run = WireRecoveryRun {
                    version: 1,
                    exposure: recovery_exposure_digest(
                        attempt.operation_id,
                        attempt.attempt_index,
                        &attempt.exposure,
                    )?,
                    phase: RecoveryRunPhase::Running,
                    run_started_ms: NOW,
                    run_deadline_ms: recovery_deadline(NOW)?,
                    automatic_runs: 1,
                    consecutive_stops: 0,
                    stop: None,
                    scan: None,
                };
                recorder.write_recovery_run(
                    RecoverySurface::Dispatch,
                    attempt,
                    &release_input(attempt),
                    &run,
                    None,
                )
            })
            .map_err(|error| progress_context(status, attempts, &[], NOW, error.into()))
    }

    /// The selected attempts that hold no matched release yet.
    fn held(status: &OperationStatus<'_>) -> Vec<RecoveryAttempt> {
        status
            .outcome_snapshot(None)
            .unwrap()
            .into_iter()
            .filter(|attempt| matched_sequence_release(attempt).is_none())
            .collect()
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_partial_sequence_failure_reports_verified_progress() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        unknown_named(&mut fx, 1);
        unknown_named(&mut fx, 2);
        let store = fx.store.clone();
        let profile = fx.profile.clone();
        let status = OperationStatus::new(&store, &profile);
        let attempts = status.outcome_snapshot(None).unwrap();
        assert_eq!(attempts.len(), 2);
        // A separate recorder commits from the same initial view.
        let other_store = PersistedWindowStore::at_path(store.path().to_owned());
        let mut other_sink = super::super::operations::tests::Sink::default();
        OperationRecorder::new(&other_store, &profile, &mut other_sink, "other")
            .record_evidence(
                attempts[1].operation_id,
                attempts[1].attempt_index,
                &pending(
                    &attempts[1],
                    NOW,
                    "evidence_pending",
                    "endpoint_unreachable",
                ),
            )
            .unwrap();
        let other_record = fx.record(attempts[1].operation_id);
        let error = driver_releases(&mut fx.recorder(), &status, &attempts).unwrap_err();
        assert_eq!(error.code(), "submission.record_unavailable");
        assert!(
            error
                .to_string()
                .contains("selected sequences: 1 released, 1 held, 0 unavailable"),
            "one selected sequence is released and the other is held: {error}"
        );
        assert_eq!(
            serde_json::to_value(fx.record(attempts[1].operation_id)).unwrap(),
            serde_json::to_value(other_record).unwrap()
        );
        let pass = crate::submission_flow::ReconcilePass::RecoveryFailed {
            legacy: Default::default(),
            recovery: RecoveryReport::default(),
            error,
        };
        let (warnings, guard) = stellar_agent_test_support::WarningCapture::capture(None);
        crate::submission_flow::finish_reconciliation(&profile, "ops", &store, None, &pass, || {
            panic!("no accounting obligation needs a writer")
        })
        .unwrap();
        drop(guard);
        let messages = format!("{:?}", warnings.seen());
        assert!(
            messages.contains("1 released, 1 held, 0 unavailable"),
            "{messages}"
        );
        assert!(
            !messages.contains("every sequence stays held"),
            "{messages}"
        );
        let release = fx.record(attempts[0].operation_id).attempts[0]
            .sequence_released
            .clone();
        assert!(release.is_some());
        for clock in [NOW - 60_000, NOW + 365 * 24 * 60 * 60 * 1_000] {
            fx.clock.set(clock);
            let reopened = PersistedWindowStore::at_path(store.path().to_owned());
            let reopened_status = OperationStatus::new(&reopened, &profile);
            assert_eq!(
                sequence_failure_detail(&reopened_status, &attempts),
                "selected sequences: 1 released, 1 held, 0 unavailable"
            );
        }
        fx.clock.set(NOW);
        let fresh = held(&status);
        assert_eq!(fresh.len(), 1);
        driver_releases(&mut fx.recorder(), &status, &fresh).unwrap();
        assert_eq!(
            sequence_failure_detail(&status, &attempts),
            "selected sequences: 2 released, 0 held, 0 unavailable"
        );
        assert_eq!(
            fx.record(attempts[0].operation_id).attempts[0].sequence_released,
            release
        );
        let before = (std::fs::read(store.path()).unwrap(), fx.sink.entries.len());
        let stale = driver_releases(&mut fx.recorder(), &status, &attempts).unwrap_err();
        assert!(
            stale
                .to_string()
                .contains("2 released, 0 held, 0 unavailable")
        );
        assert_eq!(
            (std::fs::read(store.path()).unwrap(), fx.sink.entries.len()),
            before
        );
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_sequence_failure_keeps_unavailable_state_unknown() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let attempt = stored_attempt(&mut fx);
        let status = OperationStatus::new(&fx.store, &fx.profile);
        let mut missing = attempt.clone();
        missing.attempt_index += 1;
        assert_eq!(
            sequence_failure_detail(&status, &[missing]),
            "selected sequences: 0 released, 0 held, 1 unavailable",
            "an unavailable attempt is not held"
        );
        let mut changed = attempt.clone();
        if let ExposureIdentity::Classic { tx_hash, .. } = &mut changed.exposure {
            tx_hash[0] ^= 1;
        }
        assert_eq!(
            sequence_failure_detail(&status, &[changed]),
            "selected sequences: 0 released, 0 held, 1 unavailable"
        );
        let mut bytes = std::fs::read(fx.store.path()).unwrap();
        bytes[0] ^= 1;
        std::fs::write(fx.store.path(), &bytes).unwrap();
        let read_code = status.outcome_snapshot(None).unwrap_err().submission_code();
        let detail = sequence_failure_detail(&status, &[attempt]);
        assert_eq!(
            detail,
            format!(
                "selected sequences: 0 released, 0 held, 1 unavailable; progress read refused with {read_code}"
            )
        );
        let error = RecoveryError::from(WindowStoreError::Invalid {
            detail: "commit refused".to_owned(),
        })
        .with_context(detail);
        assert_eq!(error.code(), "submission.record_unavailable");
        assert_eq!(std::fs::read(fx.store.path()).unwrap(), bytes);
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_sequence_failure_reads_the_commit_point() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::store::{
            COMMIT_FAULT_AFTER_COUNTER, COMMIT_FAULT_AFTER_PREPARED, arm_accounting_fault,
        };
        for seam in [COMMIT_FAULT_AFTER_PREPARED, COMMIT_FAULT_AFTER_COUNTER] {
            let mut fx = Fx::new();
            let attempt = stored_attempt(&mut fx);
            let store = fx.store.clone();
            let profile = fx.profile.clone();
            let attempts = [attempt];
            let error = {
                let _armed = arm_accounting_fault(seam);
                driver_releases(
                    &mut fx.recorder(),
                    &OperationStatus::new(&store, &profile),
                    &attempts,
                )
                .unwrap_err()
            };
            let expected = if seam == COMMIT_FAULT_AFTER_COUNTER {
                "selected sequences: 1 released, 0 held, 0 unavailable"
            } else {
                "selected sequences: 0 released, 1 held, 0 unavailable"
            };
            assert!(
                error.to_string().contains(expected),
                "the committed image decides release progress: {error}"
            );
            let (warnings, guard) = stellar_agent_test_support::WarningCapture::capture(None);
            crate::submission_flow::warn_status_recovery_refusal("ops", &error);
            drop(guard);
            let seen = warnings.seen();
            let logged = seen.first().unwrap();
            assert!(
                logged
                    .get("error")
                    .is_some_and(|detail| detail.contains(expected)),
                "the status warning retains durable progress: {seen:?}"
            );
            if seam == COMMIT_FAULT_AFTER_COUNTER {
                assert!(
                    logged
                        .get("message")
                        .is_some_and(|message| { !message.contains("every sequence stays held") }),
                    "the status warning does not call a committed release held: {seen:?}"
                );
            }
            let reopened = PersistedWindowStore::at_path(store.path().to_owned());
            let status = OperationStatus::new(&reopened, &profile);
            assert_eq!(sequence_failure_detail(&status, &attempts), expected);
            let fresh = held(&status);
            driver_releases(&mut fx.recorder(), &status, &fresh).unwrap();
            assert_eq!(
                sequence_failure_detail(&status, &attempts),
                "selected sequences: 1 released, 0 held, 0 unavailable"
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_entry_reports_progress_after_counter_commit() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::operations::tests::unknown_with;
        use super::super::store::COMMIT_FAULT_AFTER_COUNTER;
        use crate::submission_flow::{ReconcilePass, finish_reconciliation};

        let mut fx = Fx::new();
        let id = unknown_with(&mut fx, 1, NOW / 1_000 - 10, vec![]).id();
        bind_source(&mut fx);
        let primary = endpoint(7, NOW / 1_000).await;
        let oracle = endpoint(8, NOW / 1_000).await;
        serve_absence(&primary, 7).await;
        serve_absence(&oracle, 8).await;
        let primary_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let writer = crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
        let error = {
            // The fault hits the release write, after the reservation commits.
            let _armed = super::driver_tests::arm_write_fault(2, COMMIT_FAULT_AFTER_COUNTER);
            recover_sequences(
                &fx.store,
                &fx.profile,
                EndpointPair::from_clients(&primary_client, Some(&oracle_client)),
                &writer,
                None,
            )
            .await
            .unwrap_err()
        };
        let expected = "selected sequences: 1 released, 0 held, 0 unavailable";
        assert!(
            error.to_string().contains(expected),
            "the recovery entry reports the committed release: {error}"
        );
        assert_eq!(error.code(), "submission.record_unavailable");
        assert!(fx.record(id).attempts[0].sequence_released.is_some());
        let pass = ReconcilePass::RecoveryFailed {
            legacy: Default::default(),
            recovery: RecoveryReport::default(),
            error,
        };
        let (warnings, guard) = stellar_agent_test_support::WarningCapture::capture(None);
        finish_reconciliation(&fx.profile, "ops", &fx.store, None, &pass, || {
            Ok(Arc::clone(&writer))
        })
        .unwrap();
        drop(guard);
        let seen = warnings.seen();
        let logged = seen
            .iter()
            .find(|fields| fields.contains_key("error"))
            .unwrap();
        assert!(
            logged
                .get("error")
                .is_some_and(|detail| detail.contains(expected)),
            "the completion warning reports the committed release: {seen:?}"
        );
        assert_eq!(
            logged.get("message").map(String::as_str),
            Some("recovery: the stage refused; durable progress appears in the detail")
        );
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_dispatch_store_context_precedes_repair_refusal() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::operations::tests::{Checked, historical_without, unknown_with};
        use super::super::store::COMMIT_FAULT_AFTER_COUNTER;

        let mut fx = Fx::new();
        unknown_with(&mut fx, 1, NOW / 1_000 - 10, vec![]);
        bind_source(&mut fx);
        let (_, refused) = historical_without(&mut fx, 2, Checked::NotIncluded, "source");
        let primary = endpoint(7, NOW / 1_000).await;
        serve_absence(&primary, 7).await;
        let client = StellarRpcClient::new(&primary.uri()).unwrap();
        let writer = crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
        let receipt_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(receipt_sandbox.path());
        let receipts = crate::submission_flow::open_receipts("ops").unwrap();
        let pass = {
            // The fault hits the release write, after the reservation commits.
            let _armed = super::driver_tests::arm_write_fault(2, COMMIT_FAULT_AFTER_COUNTER);
            crate::submission_flow::reconcile_pass(
                &fx.profile,
                &fx.store,
                &client,
                Some(&client),
                Some(&receipts),
                NOW,
                || Ok(Arc::clone(&writer)),
            )
            .await
        };
        let crate::submission_flow::ReconcilePass::RecoveryFailed {
            error: RecoveryError::Context { source, detail, .. },
            ..
        } = pass
        else {
            panic!("the sequence refusal retains repair context: {pass:?}");
        };
        assert!(detail.contains(&refused.to_hex()));
        assert!(detail.contains("missing_projection_fact:source"));
        let RecoveryError::Context { source, detail, .. } = *source else {
            panic!("the sequence progress remains authoritative: {source:?}");
        };
        assert!(matches!(*source, RecoveryError::Store(_)));
        assert_eq!(
            detail,
            "selected sequences: 1 released, 0 held, 0 unavailable"
        );
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_progress_counts_only_matched_stored_releases() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let (mut fx, id, _) = unmatched_release_fixture();
        let attempts = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap();
        assert_eq!(
            sequence_failure_detail(&OperationStatus::new(&fx.store, &fx.profile), &attempts),
            "selected sequences: 0 released, 1 held, 0 unavailable"
        );
        fx.recorder()
            .record_evidence(
                id,
                1,
                &EvidenceInput {
                    sequence_released: Some(SequenceReleaseInput {
                        primary_ledger: 60,
                        witness_ledger: 60,
                        min_close_time_ms: NOW,
                    }),
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        assert_eq!(
            sequence_failure_detail(&OperationStatus::new(&fx.store, &fx.profile), &attempts),
            "selected sequences: 1 released, 0 held, 0 unavailable"
        );
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_stale_snapshot_cannot_replace_a_newer_commit() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let mut fx = Fx::new();
        let original = stored_attempt(&mut fx);
        let mut diagnostic = pending(&original, NOW, "evidence_pending", &"x".repeat(1_000));
        diagnostic.expected_attempt = Some(original.clone());
        fx.recorder()
            .record_evidence(original.operation_id, 1, &diagnostic)
            .unwrap();
        let original = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap()
            .remove(0);
        assert!(original.recovery.diagnostic.as_ref().unwrap().len() < 1_000);
        let mut mismatch = evaluate(
            &original,
            Some(&deciding(7, 11, 10)),
            Some(&deciding(7, 12, 10)),
            NOW,
            "pending",
        )
        .unwrap();
        mismatch.expected_attempt = Some(original.clone());
        fx.recorder()
            .record_evidence(original.operation_id, 1, &mismatch)
            .unwrap();
        let after = std::fs::read(fx.store.path()).unwrap();
        let rows = fx.sink.entries.len();
        assert!(
            fx.recorder()
                .record_evidence(original.operation_id, 1, &mismatch)
                .is_err()
        );
        assert_eq!(std::fs::read(fx.store.path()).unwrap(), after);
        assert_eq!(fx.sink.entries.len(), rows);
        let fresh = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap()
            .remove(0);
        assert_eq!(fresh.recovery.disagreements, 1);
        let mut release = release_input(&fresh);
        release.expected_attempt = Some(fresh.clone());
        let mut stale = pending(&fresh, NOW, "evidence_pending", "endpoint_unreachable");
        stale.expected_attempt = Some(fresh);
        fx.recorder()
            .record_evidence(original.operation_id, 1, &release)
            .unwrap();
        let after = std::fs::read(fx.store.path()).unwrap();
        let rows = fx.sink.entries.len();
        assert!(
            fx.recorder()
                .record_evidence(original.operation_id, 1, &stale)
                .is_err()
        );
        assert_eq!(std::fs::read(fx.store.path()).unwrap(), after);
        assert_eq!(fx.sink.entries.len(), rows);
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_interrupted_batch_keeps_the_latest_observation() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let mut fx = Fx::new();
        let attempt = stored_attempt(&mut fx);
        let old = WindowObservation {
            ledger: 7,
            close_time_floor_ms: NOW,
            observed_at_ms: NOW,
        };
        let latest = WindowObservation {
            ledger: 9,
            close_time_floor_ms: NOW + 1_000,
            observed_at_ms: NOW,
        };
        let mut input = pending(&attempt, NOW, "evidence_pending", "expiry_boundary_pending");
        input.observation = Some(old);
        input.expected_attempt = Some(attempt.clone());
        fx.recorder()
            .record_evidence(attempt.operation_id, 1, &input)
            .unwrap();
        assert_eq!(fx.wire().last_observation, Some(old));
        let attempt = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap()
            .remove(0);
        fx.sink.entries.clear();
        // The reached attempt's reservation carries the prefix's latest observation.
        let run = WireRecoveryRun {
            version: 1,
            exposure: recovery_exposure_digest(
                attempt.operation_id,
                attempt.attempt_index,
                &attempt.exposure,
            )
            .unwrap(),
            phase: RecoveryRunPhase::Running,
            run_started_ms: NOW,
            run_deadline_ms: recovery_deadline(NOW).unwrap(),
            automatic_runs: 1,
            consecutive_stops: 0,
            stop: None,
            scan: None,
        };
        let w1 = EvidenceInput {
            observation: Some(latest),
            ..EvidenceInput::default()
        };
        fx.recorder()
            .write_recovery_run(RecoverySurface::Dispatch, &attempt, &w1, &run, None)
            .unwrap();
        assert_eq!(fx.wire().last_observation, Some(latest));
        assert!(fx.sink.entries.is_empty());
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_sequence_release_audited_without_new_rows() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let mut fx = Fx::new();
        let attempt = stored_attempt(&mut fx);
        let input = release_input(&attempt);
        let mut rows_only = input.clone();
        rows_only.sequence_released = None;
        fx.recorder()
            .record_evidence(attempt.operation_id, 1, &rows_only)
            .unwrap();
        fx.sink.entries.clear();
        let commit = fx
            .recorder()
            .record_evidence(attempt.operation_id, 1, &input)
            .unwrap()
            .unwrap();
        assert_eq!(fx.sink.entries.len(), 1);
        let EventKind::OperationEvidence {
            evidence_seqs,
            sequence_released,
            commit_id,
            primary_ledger,
            witness_ledger,
            min_close_time_ms,
            ..
        } = &fx.sink.entries[0].event_kind
        else {
            panic!("evidence audit required")
        };
        assert_eq!(*evidence_seqs, None);
        assert!(*sequence_released);
        assert_eq!(commit_id, &commit.to_hex());
        assert_eq!(
            (*primary_ledger, *witness_ledger, *min_close_time_ms),
            (Some(7), Some(7), Some(11_000))
        );
        let proof = fx.record(attempt.operation_id).attempts[0]
            .sequence_released
            .clone()
            .unwrap();
        assert_eq!(proof.commit_id, commit);
        assert_eq!(proof.released_at_ms, NOW);
        let mut replacement = input;
        replacement
            .sequence_released
            .as_mut()
            .unwrap()
            .primary_ledger = 99;
        fx.recorder()
            .record_evidence(attempt.operation_id, 1, &replacement)
            .unwrap();
        assert_eq!(
            fx.record(attempt.operation_id).attempts[0]
                .sequence_released
                .as_ref(),
            Some(&proof)
        );
        assert_eq!(fx.sink.entries.len(), 1);
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_state_only_update_appends_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let attempt = stored_attempt(&mut fx);
        fx.sink.entries.clear();
        let observation = WindowObservation {
            ledger: 10,
            close_time_floor_ms: NOW,
            observed_at_ms: NOW,
        };
        let input = EvidenceInput {
            recovery: Some(RecoveryUpdate {
                primary_cursor: Some(2),
                witness_cursor: Some(3),
                disagreements: 4,
                last_pass_at_ms: Some(NOW),
                last_outcome: Some("evidence_pending".to_owned()),
                ..RecoveryUpdate::default()
            }),
            observation: Some(observation),
            ..EvidenceInput::default()
        };
        assert_eq!(
            fx.recorder()
                .record_evidence(attempt.operation_id, 1, &input)
                .unwrap(),
            None
        );
        assert!(fx.sink.entries.is_empty());
        assert_eq!(fx.wire().last_observation, Some(observation));
        let snapshot = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap();
        assert_eq!(snapshot[0].recovery, input.recovery.unwrap());
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_release_append_failure_commits_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let attempt = stored_attempt(&mut fx);
        let before = std::fs::read(fx.store.path()).unwrap();
        fx.sink.fail = true;
        let error = fx
            .recorder()
            .record_evidence(attempt.operation_id, 1, &release_input(&attempt))
            .unwrap_err();
        assert_eq!(error.submission_code(), "audit.append_failed");
        assert_eq!(std::fs::read(fx.store.path()).unwrap(), before);
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn recovery_outcome_classes_and_pass_time_survive_restart() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let attempt = stored_attempt(&mut fx);
        for (index, class) in [
            "concurring",
            "evidence_pending",
            "disagreement",
            "witness_unconfigured",
        ]
        .into_iter()
        .enumerate()
        {
            let now = NOW + index as u64;
            let mut input = pending(&attempt, now, class, "detail");
            input.recovery.as_mut().unwrap().history_incomplete = index == 0;
            fx.recorder()
                .record_evidence(attempt.operation_id, 1, &input)
                .unwrap();
            let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
            let snapshot = OperationStatus::new(&reopened, &fx.profile)
                .outcome_snapshot(None)
                .unwrap();
            assert_eq!(snapshot[0].recovery.last_outcome.as_deref(), Some(class));
            assert_eq!(snapshot[0].recovery.last_pass_at_ms, Some(now));
            assert!(snapshot[0].recovery.history_incomplete);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_pass_respects_call_budget_and_deadline() {
        let mut budget = Budget::new();
        for _ in 0..4 {
            budget
                .read(true, async {
                    Ok::<_, crate::client::RecoveryReadError>(())
                })
                .await
                .unwrap();
        }
        assert_eq!(
            budget
                .read(true, async {
                    Ok::<_, crate::client::RecoveryReadError>(())
                })
                .await,
            Err(ReadFailure::Pending)
        );
        for _ in 0..24 {
            budget
                .read(false, async {
                    Ok::<_, crate::client::RecoveryReadError>(())
                })
                .await
                .unwrap();
        }
        assert_eq!(
            budget
                .read(false, async {
                    Ok::<_, crate::client::RecoveryReadError>(())
                })
                .await,
            Err(ReadFailure::Pending)
        );
        assert_eq!(
            budget.used,
            RecoveryRequests {
                shared: 4,
                attempt: 24
            }
        );
        let mut budget = Budget::new();
        let start = Instant::now();
        budget
            .read(true, async {
                tokio::time::sleep(Duration::from_secs(13)).await;
                Ok::<_, crate::client::RecoveryReadError>(())
            })
            .await
            .unwrap();
        assert_eq!(
            budget
                .read::<(), crate::client::RecoveryReadError>(false, std::future::pending())
                .await,
            Err(ReadFailure::Deadline)
        );
        assert_eq!(start.elapsed(), PASS_DURATION);
        assert_eq!(budget.used.attempt, 1);
    }

    #[cfg(feature = "mainnet-write")]
    pub(super) async fn exposed_fixture(
        label: &str,
    ) -> (
        crate::checked::fixtures::LedgerFixture,
        crate::OperationAttempt,
        crate::SubmissionIntent,
    ) {
        use crate::checked::fixtures::{self, LedgerFixture};
        use crate::{MainnetSubmitGrant, SubmissionRecorder};
        let fx = LedgerFixture::new(label, NOW);
        let unsigned = fixtures::unsigned_envelope();
        let signed = fixtures::signed_envelope();
        let intent = fixtures::intent(&signed);
        let holds = vec![fixtures::hold(&fx.name, NOW, 100)];
        let (attempt, authorization) = fx.linked_attempt(
            fixtures::tx_binding(unsigned.envelope_xdr(), unsigned.tx_hash_hex()),
            &holds,
            "order-1",
        );
        let recorder = fx
            .recorder(holds, Some(Arc::clone(&fx.writer)))
            .with_operation(Some(attempt))
            .with_pre_exposure_ledger(Some(7))
            .with_observation(Some(WindowObservation {
                ledger: 9,
                close_time_floor_ms: NOW - 1_000,
                observed_at_ms: NOW,
            }));
        recorder
            .pre_send_authorized(&intent, MainnetSubmitGrant::Tx(authorization).into())
            .await
            .unwrap();
        recorder
            .outcome(
                &intent,
                &crate::SubmissionOutcome::Timeout {
                    tx_hash: intent.tx_hash.clone(),
                },
            )
            .await;
        drop(recorder);
        (fx, attempt, intent)
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_submission_readiness_persists_last_observation() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::SubmissionRecorder;
        use crate::checked::fixtures;
        let (fx, attempt, intent) = exposed_fixture("recovery-observation").await;
        let read = || {
            let bytes = std::fs::read(fx.window.path()).unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes[32..]).unwrap()
        };
        let before = read()["last_observation"].clone();
        assert_eq!(
            before,
            json!({"ledger":9,"close_time_floor_ms":NOW-1_000,"observed_at_ms":NOW})
        );
        assert_eq!(
            fx.operation_record(attempt)["attempts"][0]["pre_exposure_ledger"],
            7
        );
        let unsigned = fixtures::unsigned_envelope();
        let mint_refused = fx.try_mint(
            fixtures::tx_binding(unsigned.envelope_xdr(), unsigned.tx_hash_hex()),
            &[],
            None,
            "approval-2",
        );
        assert!(
            matches!(
                mint_refused,
                Err(crate::policy_state::WindowStoreError::DuplicateSequence { .. })
            ),
            "{mint_refused:?}"
        );
        assert_eq!(read()["last_observation"], before);
        let grant = fx.seed_legacy_v21_grant(
            fixtures::tx_binding(unsigned.envelope_xdr(), unsigned.tx_hash_hex()),
            &[],
            None,
            None,
        );
        assert!(
            fx.recorder(vec![], Some(Arc::clone(&fx.writer)))
                .with_observation(None)
                .pre_send_authorized(&intent, crate::MainnetSubmitGrant::Tx(grant).into())
                .await
                .is_err()
        );
        assert_eq!(read()["last_observation"], before);
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_sequence_reuse_keeps_replay_approval_and_hold_guards() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::operations::{
            BusinessId, IntentSlot, OpenOutcome, OpenRequest, OperationKind, OperationTool,
        };
        use stellar_agent_core::profile::receipt::{BeginSubmissionOutcome, ReceiptStore};
        let (fx, attempt, intent) = exposed_fixture("recovery-guards").await;
        let before = std::fs::read(fx.window.path()).unwrap();
        let before: serde_json::Value = serde_json::from_slice(&before[32..]).unwrap();
        assert!(!before["entries"].as_array().unwrap().is_empty());
        let mut writer = fx.writer.lock().unwrap();
        let mut recorder =
            OperationRecorder::new(&fx.window, &fx.profile, &mut *writer, "recovery");
        recorder
            .record_evidence(
                attempt.operation_id,
                1,
                &EvidenceInput {
                    sequence_released: Some(SequenceReleaseInput {
                        primary_ledger: 10,
                        witness_ledger: 10,
                        min_close_time_ms: NOW + 121_000,
                    }),
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        let unsigned = crate::checked::fixtures::unsigned_envelope();
        let xdr = unsigned.envelope_xdr();
        let mut request = OpenRequest {
            business_id: Some(BusinessId::parse("order-1").unwrap()),
            tool: OperationTool::CliPay,
            kind: OperationKind::Pay,
            intent: IntentSlot::Envelope {
                unsigned_envelope_sha256: crate::operation_entry::unsigned_envelope_sha256(xdr),
                intent_digest: [7; 32],
                max_time: crate::operation_entry::envelope_max_time(xdr).unwrap(),
            },
            envelope_xdr: Some(xdr.to_owned()),
            prepared_decision: None,
            rule_ttl_ms: None,
        };
        assert!(matches!(
            recorder.open(&request).unwrap(),
            OpenOutcome::Replay(_)
        ));
        request.intent = IntentSlot::Canonical {
            intent_digest: [8; 32],
            intent: json!({}),
        };
        assert!(matches!(
            recorder.open(&request).unwrap(),
            OpenOutcome::Conflict
        ));
        let _window =
            WindowStoreLock::acquire_for(fx.window.path(), &fx.profile.policy_window_state_key_id)
                .unwrap();
        let status = OperationStatus::new(&fx.window, &fx.profile);
        assert!(matches!(
            fx.receipts
                .begin_submission_releasing(
                    stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                    &intent.envelope_hash,
                    &intent.tx_hash,
                    &intent.source,
                    intent.sequence,
                    intent.max_time,
                    9,
                    None,
                    &status
                )
                .unwrap(),
            BeginSubmissionOutcome::AlreadyPresent(_)
        ));
        let nonce_store = ReceiptStore::open_at(fx.dir.path(), "nonce-guard").unwrap();
        nonce_store
            .begin_submission_with_approval(
                stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                &intent.envelope_hash,
                &intent.tx_hash,
                &intent.source,
                intent.sequence,
                intent.max_time,
                9,
                Some("approval"),
            )
            .unwrap();
        assert!(matches!(
            nonce_store
                .begin_submission_releasing(
                    stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                    &"04".repeat(32),
                    &intent.tx_hash,
                    &intent.source,
                    intent.sequence,
                    intent.max_time,
                    9,
                    Some("approval"),
                    &status
                )
                .unwrap(),
            BeginSubmissionOutcome::DuplicateApproval(_)
        ));
        let after = std::fs::read(fx.window.path()).unwrap();
        let after: serde_json::Value = serde_json::from_slice(&after[32..]).unwrap();
        assert_eq!(after["holds"], before["holds"]);
        assert_eq!(after["entries"], before["entries"]);
        assert_eq!(after["authorizations"], before["authorizations"]);
        assert_eq!(
            fx.operation_record(attempt)["state"],
            "sent_outcome_unknown"
        );
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_claim_takes_window_then_receipt_and_one_claim_wins() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::receipt::BeginSubmissionOutcome;
        let (fx, attempt, intent) = exposed_fixture("recovery-locks").await;
        {
            let mut writer = fx.writer.lock().unwrap();
            OperationRecorder::new(&fx.window, &fx.profile, &mut *writer, "recovery")
                .record_evidence(
                    attempt.operation_id,
                    1,
                    &EvidenceInput {
                        sequence_released: Some(SequenceReleaseInput {
                            primary_ledger: 10,
                            witness_ledger: 10,
                            min_close_time_ms: NOW + 121_000,
                        }),
                        ..EvidenceInput::default()
                    },
                )
                .unwrap();
        }
        let barrier = std::sync::Barrier::new(2);
        let results = std::thread::scope(|scope| {
            let handles: Vec<_> = [3_u8, 4]
                .into_iter()
                .map(|byte| {
                    let fx = &fx;
                    let intent = &intent;
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        let writer = fx.writer.lock().unwrap();
                        with_sequence_releases(&fx.window, &fx.profile, &writer, None, |releases| {
                            assert!(
                                WindowStoreLock::acquire_for(
                                    fx.window.path(),
                                    &fx.profile.policy_window_state_key_id
                                )
                                .is_err()
                            );
                            fx.receipts
                                .begin_submission_releasing(
                                    stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                                    &stellar_agent_core::hex::encode(&[byte; 32]),
                                    &intent.tx_hash,
                                    &intent.source,
                                    intent.sequence,
                                    intent.max_time,
                                    9,
                                    None,
                                    releases,
                                )
                                .unwrap()
                        })
                        .unwrap()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, BeginSubmissionOutcome::Recorded))
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, BeginSubmissionOutcome::DuplicateSequence(_)))
                .count(),
            1
        );
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_pass_persists_last_observation() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let primary = endpoint(7, NOW / 1_000).await;
        let oracle = endpoint(8, NOW / 1_000).await;
        let primary_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let (writer, _) = crate::checked::fixtures::keyed_writer(&fx.profile.audit_log_path);
        macro_rules! pass {
            ($fx:expr) => {
                recover_sequences(
                    &$fx.store,
                    &$fx.profile,
                    EndpointPair::from_clients(&primary_client, Some(&oracle_client)),
                    &writer,
                    None,
                )
            };
        }
        // A pass without an attempt to evaluate reads and writes nothing.
        assert!(!fx.store.path().exists());
        assert_eq!(pass!(fx).await.unwrap(), RecoveryReport::default());
        assert!(methods(&primary).await.is_empty() && methods(&oracle).await.is_empty());
        assert!(!fx.store.path().exists());
        // A reached attempt's reservation persists the primary observation.
        unknown_with(&mut fx, 1, NOW / 1_000 - 10, vec![]);
        assert_eq!(pass!(fx).await.unwrap().evaluated, 1);
        let stored = fx
            .wire()
            .last_observation
            .expect("the pass observes the primary");
        assert_eq!(stored.ledger, 7);
        // A prefix failure reaches no attempt and writes nothing, even after
        // the primary health read succeeds.
        fx.clock.set(NOW + 30_000);
        let before = std::fs::read(fx.store.path()).unwrap();
        oracle.reset().await;
        mount(
            &oracle,
            "getNetwork",
            stellar_agent_test_support::signed_envelope::get_network_result(
                stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
            ),
        )
        .await;
        let report = pass!(fx).await.unwrap();
        assert_eq!(report.evaluated, 0);
        assert_eq!(report.requests.attempt, 0);
        assert_eq!(rpc_request_count(&primary, "getHealth").await, 2);
        assert_eq!(std::fs::read(fx.store.path()).unwrap(), before);
        assert_eq!(fx.wire().last_observation, Some(stored));
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_legacy_stage_runs_unchanged_before_recovery() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::checked::fixtures::{self, LedgerFixture};
        let fx = LedgerFixture::new("recovery-nonempty-stages", NOW);
        let primary = endpoint(7, NOW / 1_000).await;
        let oracle = endpoint(8, NOW / 1_000).await;
        for server in [&primary, &oracle] {
            mount(
                server,
                "getTransaction",
                json!({
                    "status":"NOT_FOUND", "latestLedger":8, "oldestLedger":1,
                    "latestLedgerCloseTime":(NOW/1_000).to_string(), "oldestLedgerCloseTime":"1"
                }),
            )
            .await;
        }
        let client = StellarRpcClient::new(&primary.uri()).unwrap();
        let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let hold = super::super::SubmissionHold {
            destinations: Default::default(),
            chain_scope: super::super::ChainScope::for_chain(fx.profile.chain_id),
            id: "b5".repeat(32),
            tx_hash: "b5".repeat(32),
            source: fixtures::account([1; 32]),
            sequence: 5,
            max_time: NOW / 1_000 - 10,
            pending_since_ms: NOW - super::super::RECONCILE_MIN_AGE_MS,
            submission_ledger: 1,
            submission_anchor: None,
            operator_required: false,
        };
        fx.window
            .record_pending(&fx.profile, &[fixtures::hold(&fx.name, NOW, 500)], &hold)
            .unwrap();
        fx.receipts
            .try_begin(
                &hold.id,
                &hold.tx_hash,
                &hold.source,
                hold.sequence,
                hold.max_time,
                hold.submission_ledger,
            )
            .unwrap();
        fx.receipts.mark_submitted(&hold.id).unwrap();
        let reservations = fx.window.pending_reservations(&fx.profile).unwrap();
        let receipt = fx.receipts.get(&hold.id).unwrap();
        let expected = fx
            .window
            .reconcile_due(
                &fx.profile,
                &client,
                Some(&fx.receipts),
                NOW,
                super::super::RECONCILE_BUDGET,
            )
            .await
            .unwrap();
        assert_eq!(expected.rpc_calls, 0);
        let primary_before = primary.received_requests().await.unwrap().len();
        let oracle_before = oracle.received_requests().await.unwrap().len();
        assert_eq!(primary_before + oracle_before, 0);
        crate::submission_flow::RECOVERY_STAGE_TRACE.with_borrow_mut(Vec::clear);
        let calls = std::cell::Cell::new(0);
        let result = crate::submission_flow::reconcile_pass(
            &fx.profile,
            &fx.window,
            &client,
            Some(&oracle_client),
            Some(&fx.receipts),
            NOW,
            || {
                calls.set(calls.get() + 1);
                Ok(Arc::clone(&fx.writer))
            },
        )
        .await;
        assert!(matches!(
            result,
            crate::submission_flow::ReconcilePass::Recovered { .. }
        ));
        let crate::submission_flow::ReconcilePass::Recovered {
            legacy: actual,
            recovery: _,
        } = result
        else {
            panic!("completed pass required");
        };
        assert_eq!(actual, expected);
        assert_eq!(calls.get(), 1);
        let total = primary.received_requests().await.unwrap().len() - primary_before
            + oracle.received_requests().await.unwrap().len()
            - oracle_before;
        // No attempt is due, so the recovery stage sends nothing.
        assert_eq!(total - actual.rpc_calls, 0);
        assert_eq!(total, 0);
        assert_eq!(
            fx.window.pending_reservations(&fx.profile).unwrap(),
            reservations
        );
        assert_eq!(fx.receipts.get(&hold.id).unwrap(), receipt);
        crate::submission_flow::RECOVERY_STAGE_TRACE
            .with_borrow(|trace| assert_eq!(trace, &["expire", "legacy", "recovery", "release"]));
    }

    use crate::poll_test_support::rpc_methods as methods;

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_idle_stage_sends_no_request() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // No operation record exists, so the recovery snapshot is empty.
        let fx = crate::checked::fixtures::LedgerFixture::new("recovery-idle", NOW);
        assert!(
            OperationStatus::new(&fx.window, &fx.profile)
                .outcome_snapshot(None)
                .unwrap()
                .is_empty()
        );
        let primary = endpoint(7, NOW / 1_000).await;
        let oracle = endpoint(8, NOW / 1_000).await;
        let client = StellarRpcClient::new(&primary.uri()).unwrap();
        let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        fx.window
            .reconcile_due(
                &fx.profile,
                &client,
                Some(&fx.receipts),
                NOW,
                super::super::RECONCILE_BUDGET,
            )
            .await
            .unwrap();
        let legacy = (methods(&primary).await, methods(&oracle).await);
        let bytes = std::fs::read(fx.window.path()).ok();
        let result = crate::submission_flow::reconcile_pass(
            &fx.profile,
            &fx.window,
            &client,
            Some(&oracle_client),
            Some(&fx.receipts),
            NOW,
            || Ok(Arc::clone(&fx.writer)),
        )
        .await;
        assert!(
            matches!(
                result,
                crate::submission_flow::ReconcilePass::Recovered { .. }
            ),
            "{result:?}"
        );
        let both = (methods(&primary).await, methods(&oracle).await);
        let pass = (
            both.0[legacy.0.len()..].to_vec(),
            both.1[legacy.1.len()..].to_vec(),
        );
        assert_eq!(pass, legacy);
        assert_eq!(std::fs::read(fx.window.path()).ok(), bytes);
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_refused_stage_keeps_the_legacy_report() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        let (fx, attempt, _) = exposed_fixture("recovery-refused-stage").await;
        // A reservation past its accounting horizon and older than the legacy
        // age threshold, whose receipt cannot be written while its lock is held.
        let hold = super::super::SubmissionHold {
            destinations: Default::default(),
            chain_scope: super::super::ChainScope::for_chain(fx.profile.chain_id),
            id: "c6".repeat(32),
            tx_hash: "c7".repeat(32),
            source: crate::checked::fixtures::account([3; 32]),
            sequence: 9,
            max_time: NOW / 1_000 - 120,
            pending_since_ms: NOW,
            submission_ledger: 1,
            submission_anchor: None,
            operator_required: false,
        };
        let entry = WindowEntry::new(
            StateKey::new(&fx.name, 1, "native", 60),
            hold.pending_since_ms,
            300,
            WindowLimit::Amount {
                asset: "native".to_owned(),
                window: "1d".to_owned(),
                max_stroops: 1_000_000,
            },
        );
        fx.window
            .record_pending(&fx.profile, &[entry], &hold)
            .unwrap();
        fx.receipts
            .try_begin(
                &hold.id,
                &hold.tx_hash,
                &hold.source,
                hold.sequence,
                hold.max_time,
                hold.submission_ledger,
            )
            .unwrap();
        fx.receipts.mark_submitted(&hold.id).unwrap();
        let held_receipt = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(fx.receipts.lock_file_path().unwrap())
            .unwrap();
        held_receipt.try_lock().unwrap();
        // The pass runs past the legacy age threshold. The legacy expiry asks
        // no endpoint; the recovery identity read names another network.
        let later = NOW + 2 * super::super::RECONCILE_MIN_AGE_MS;
        fx.clock.set(later);
        let primary = endpoint(7, later / 1_000).await;
        let oracle = endpoint(8, later / 1_000).await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method":"getNetwork"})))
            .respond_with(EchoIdResponder::new(
                stellar_agent_test_support::signed_envelope::get_network_result("wrong"),
            ))
            .with_priority(1)
            .mount(&oracle)
            .await;
        let client = StellarRpcClient::new(&primary.uri()).unwrap();
        let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let before = fx.operation_record(attempt);
        let result = crate::submission_flow::reconcile_pass(
            &fx.profile,
            &fx.window,
            &client,
            Some(&oracle_client),
            Some(&fx.receipts),
            later,
            || Ok(Arc::clone(&fx.writer)),
        )
        .await;
        let crate::submission_flow::ReconcilePass::RecoveryFailed { legacy, error, .. } = &result
        else {
            panic!("a refused recovery stage keeps the legacy report: {result:?}");
        };
        assert_eq!(
            (legacy.released, legacy.receipt_write_failed),
            (1, 1),
            "{legacy:?}"
        );
        assert_eq!(legacy.settled.len(), 1);
        assert_eq!(error.code(), "network.witness_unavailable");
        assert_eq!(fx.operation_record(attempt), before);
        let (warnings, _guard) = stellar_agent_test_support::WarningCapture::capture(None);
        let _ = crate::submission_flow::finish_reconciliation(
            &fx.profile,
            &fx.name,
            &fx.window,
            Some(&fx.receipts),
            &result,
            || Ok(Arc::clone(&fx.writer)),
        );
        let messages: Vec<String> = warnings
            .seen()
            .iter()
            .filter_map(|fields| fields.get("message").cloned())
            .collect();
        for expected in [
            "window reconcile: receipt writes stay owed",
            "recovery: the stage refused; unresolved sequences stay held",
        ] {
            assert!(
                messages.iter().any(|message| message.contains(expected)),
                "{expected}: {messages:?}"
            );
        }
        drop(held_receipt);
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_empty_pass_acquires_one_writer() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fx = crate::checked::fixtures::LedgerFixture::new("recovery-stages", NOW);
        let client = StellarRpcClient::new("http://127.0.0.1:1").unwrap();
        let expected = fx
            .window
            .reconcile_due(
                &fx.profile,
                &client,
                None,
                NOW,
                super::super::RECONCILE_BUDGET,
            )
            .await
            .unwrap();
        crate::submission_flow::RECOVERY_STAGE_TRACE.with_borrow_mut(Vec::clear);
        let calls = std::cell::Cell::new(0);
        let result = crate::submission_flow::reconcile_pass(
            &fx.profile,
            &fx.window,
            &client,
            None,
            None,
            NOW,
            || {
                calls.set(calls.get() + 1);
                Ok(Arc::clone(&fx.writer))
            },
        )
        .await;
        assert!(matches!(
            result,
            crate::submission_flow::ReconcilePass::Recovered { .. }
        ));
        let crate::submission_flow::ReconcilePass::Recovered {
            legacy: actual,
            recovery: _,
        } = result
        else {
            panic!("completed pass required")
        };
        assert_eq!(actual, expected);
        assert_eq!(actual.rpc_calls, 0);
        assert_eq!(calls.get(), 1);
        crate::submission_flow::RECOVERY_STAGE_TRACE
            .with_borrow(|trace| assert_eq!(trace, &["expire", "legacy", "recovery", "release"]));
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_targeted_status_evaluates_only_the_requested_attempt() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        unknown_with(&mut fx, 1, NOW / 1_000 - 10, vec![]);
        bind_source(&mut fx);
        unknown_with(&mut fx, 2, NOW / 1_000 - 10, vec![]);
        let mut snapshots = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap();
        // The request names order-2, whose fixture source fails StrKey validation,
        // so its absence stays unvalidated. Both attempts start at the fixed
        // clock, and the snapshot order between them follows random ids.
        snapshots.sort_by_key(|snapshot| {
            !matches!(snapshot.exposure, ExposureIdentity::Classic { tx_hash, .. }
                if tx_hash == [2 ^ 0x80; 32])
        });
        let untouched = fx.record(snapshots[1].operation_id);
        let ExposureIdentity::Classic { tx_hash, .. } = snapshots[0].exposure else {
            panic!("classic attempt required")
        };
        let primary = endpoint(7, NOW / 1_000).await;
        let oracle = endpoint(8, NOW / 1_000).await;
        serve_absence(&primary, 7).await;
        serve_absence(&oracle, 8).await;
        let primary_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let (writer, _) = crate::checked::fixtures::keyed_writer(&fx.profile.audit_log_path);
        let receipt_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let home = receipt_sandbox.path();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home);
        crate::submission_flow::RECOVERY_STAGE_TRACE.with_borrow_mut(Vec::clear);
        let result = crate::submission_flow::transaction_status(
            crate::submission_flow::StatusRequest {
                profile: &fx.profile,
                profile_name: "ops",
                tx_hash: &stellar_agent_core::hex::encode(&tx_hash),
                window: &fx.store,
                client: &primary_client,
                oracle: Some(&oracle_client),
                retry_recovery: false,
                surface: RecoverySurface::CliStatus,
            },
            || Ok(home.join("approvals")),
            || Ok(Arc::clone(&writer)),
        )
        .await
        .unwrap();
        assert_eq!(result.chain_status, "UNKNOWN");
        assert_eq!(result.recovery.attempts[0].tx_hash, tx_hash);
        assert_eq!(rpc_request_count(&primary, "getTransaction").await, 1);
        assert_eq!(rpc_request_count(&oracle, "getTransaction").await, 1);
        assert!(result.record.is_none());
        assert!(result.reservation.is_none());
        assert!(!result.reservation_open);
        assert_eq!(
            serde_json::to_value(fx.record(snapshots[1].operation_id)).unwrap(),
            serde_json::to_value(untouched).unwrap()
        );
        assert_eq!(
            fx.record(snapshots[0].operation_id).attempts[0]
                .recovery
                .as_ref()
                .unwrap()
                .last_pass_at_ms,
            Some(NOW)
        );
        assert_eq!(rpc_request_count(&primary, "getLedgers").await, 1);
        assert_eq!(rpc_request_count(&oracle, "getLedgers").await, 1);
        crate::submission_flow::RECOVERY_STAGE_TRACE.with_borrow(|trace| {
            assert_eq!(
                trace,
                &["release"],
                "the targeted pass ends with one release sweep"
            )
        });
    }

    /// This attempt's unsettled lookup returns cached status without recovery
    /// reads or a release sweep. Its recovery state stays unchanged.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn unsettled_status_runs_no_recovery_stage() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        unknown_with(&mut fx, 1, NOW / 1_000 - 10, vec![]);
        bind_source(&mut fx);
        let snapshots = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap();
        let before = fx.record(snapshots[0].operation_id);
        let ExposureIdentity::Classic { tx_hash, .. } = snapshots[0].exposure else {
            panic!("classic attempt required")
        };
        let primary = endpoint(7, NOW / 1_000).await;
        let oracle = endpoint(8, NOW / 1_000).await;
        serve_absence(&primary, 7).await;
        serve_absence(&oracle, 8).await;
        let primary_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let (writer, _) = crate::checked::fixtures::keyed_writer(&fx.profile.audit_log_path);
        let receipt_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let home = receipt_sandbox.path();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home);
        crate::submission_flow::RECOVERY_STAGE_TRACE.with_borrow_mut(Vec::clear);
        let result = crate::submission_flow::transaction_status_unsettled(
            crate::submission_flow::StatusRequest {
                profile: &fx.profile,
                profile_name: "ops",
                tx_hash: &stellar_agent_core::hex::encode(&tx_hash),
                window: &fx.store,
                client: &primary_client,
                oracle: Some(&oracle_client),
                retry_recovery: false,
                surface: RecoverySurface::CliStatus,
            },
            || Ok(home.join("approvals")),
            || Ok(Arc::clone(&writer)),
        )
        .await
        .unwrap();
        assert_eq!(result.recovery.attempts[0].tx_hash, tx_hash);
        for server in [&primary, &oracle] {
            assert_eq!(rpc_request_count(server, "getLedgers").await, 0);
        }
        assert_eq!(rpc_request_count(&oracle, "getTransaction").await, 0);
        assert_eq!(
            serde_json::to_value(fx.record(snapshots[0].operation_id)).unwrap(),
            serde_json::to_value(before).unwrap(),
            "the attempt's recovery state is unchanged"
        );
        crate::submission_flow::RECOVERY_STAGE_TRACE
            .with_borrow(|trace| assert!(trace.is_empty(), "no release sweep runs: {trace:?}"));
    }

    /// Records one owed accounting expiry, so the drain needs the audit
    /// writer, and returns its decision id.
    #[cfg(feature = "mainnet-write")]
    fn owe_one_accounting_expiry(fx: &Fx) -> String {
        let expired = super::super::SubmissionHold {
            destinations: Default::default(),
            chain_scope: super::super::ChainScope::for_chain(fx.profile.chain_id),
            id: "e1".repeat(32),
            tx_hash: "e2".repeat(32),
            source: crate::checked::fixtures::account([1; 32]),
            sequence: 9,
            max_time: NOW / 1_000 - 120,
            pending_since_ms: NOW - 200_000,
            submission_ledger: 1,
            submission_anchor: None,
            operator_required: false,
        };
        fx.store
            .record_pending(
                &fx.profile,
                &[stellar_agent_core::policy::v1::criteria::state_store::WindowEntry::new(
                    stellar_agent_core::policy::v1::criteria::state_store::StateKey::new(
                        "ops", 1, "native", 60,
                    ),
                    NOW - 200_000,
                    300,
                    stellar_agent_core::policy::v1::criteria::state_store::WindowLimit::Amount {
                        asset: "native".to_owned(),
                        window: "1d".to_owned(),
                        max_stroops: 1_000_000,
                    },
                )],
                &expired,
            )
            .unwrap();
        fx.store
            .expire_accounting(&fx.profile, None, &expired, NOW)
            .unwrap();
        let owed = fx.store.owed_accounting_expiries(&fx.profile).unwrap();
        let [decision_id] = owed.unacknowledged.as_slice() else {
            panic!("one owed decision required: {owed:?}")
        };
        decision_id.as_str().to_owned()
    }

    /// Targeted status acquires one writer after reconciliation, runs the
    /// driver once, and makes its diagnostic lookup outside recovery. A
    /// failed lookup returns `ChainQueryFailed` while the committed recovery
    /// result stays durable.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_status_shares_one_writer_and_keeps_committed_recovery() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let id = unknown_with(&mut fx, 1, NOW / 1_000 - 10, vec![]).id();
        bind_source(&mut fx);
        // The drain owes one row, so it needs the shared writer too.
        let decision_id = owe_one_accounting_expiry(&fx);
        let snapshot = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap();
        let ExposureIdentity::Classic { tx_hash, .. } = snapshot[0].exposure else {
            panic!("classic attempt required")
        };
        let primary = endpoint(7, NOW / 1_000).await;
        let oracle = endpoint(8, NOW / 1_000).await;
        serve_absence(&oracle, 8).await;
        let lookups = std::sync::atomic::AtomicUsize::new(0);
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method":"getTransaction"})))
            .respond_with(move |request: &wiremock::Request| {
                if lookups.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    wiremock::Respond::respond(
                        &EchoIdResponder::new(json!({"status":"NOT_FOUND", "oldestLedger":1,
                            "latestLedger":7, "oldestLedgerCloseTime":1,
                            "latestLedgerCloseTime":NOW/1000})),
                        request,
                    )
                } else {
                    wiremock::ResponseTemplate::new(500)
                }
            })
            .with_priority(1)
            .mount(&primary)
            .await;
        serve_absence(&primary, 7).await;
        let primary_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let (writer, _) = crate::checked::fixtures::keyed_writer(&fx.profile.audit_log_path);
        let receipt_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let home = receipt_sandbox.path();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home);
        let calls = std::cell::Cell::new(0);
        let mut committed = CommittedBatch::default();
        let result = crate::submission_flow::transaction_status_committed(
            crate::submission_flow::StatusRequest {
                profile: &fx.profile,
                profile_name: "ops",
                tx_hash: &stellar_agent_core::hex::encode(&tx_hash),
                window: &fx.store,
                client: &primary_client,
                oracle: Some(&oracle_client),
                retry_recovery: false,
                surface: RecoverySurface::CliStatus,
            },
            || Ok(home.join("approvals")),
            || {
                calls.set(calls.get() + 1);
                Ok(Arc::clone(&writer))
            },
            &mut committed,
        )
        .await;
        let result = result.unwrap();
        assert_eq!(result.chain_status, "NOT_FOUND");
        assert_eq!(result.recovery.attempts[0].operation_id, id);
        assert!(matches!(
            result.recovery.attempts[0].result,
            RecoveryResult::NeverApplicable { .. }
        ));
        assert_eq!(calls.get(), 1);
        // The cached decision also reaches the caller's batch.
        let edges: Vec<_> = committed
            .into_iter()
            .map(|edge| (edge.operation_id(), edge.state(), edge.attempt_index()))
            .collect();
        assert_eq!(edges, vec![(id, OperationState::NotIncluded, Some(1))]);
        // The drain delivered its owed row through the same writer.
        assert!(
            std::fs::read_to_string(&fx.profile.audit_log_path)
                .unwrap()
                .contains(decision_id.as_str())
        );
        assert!(
            fx.store
                .owed_accounting_expiries(&fx.profile)
                .unwrap()
                .unacknowledged
                .is_empty()
        );
        // The managed answer uses only recovery's transaction pair.
        assert_eq!(rpc_request_count(&primary, "getTransaction").await, 1);
        assert_eq!(rpc_request_count(&oracle, "getTransaction").await, 1);
        assert_eq!(rpc_request_count(&primary, "getLedgers").await, 1);
        let record = fx.record(id);
        assert_eq!(record.state, OperationState::NotIncluded);
        assert!(record.attempts[0].sequence_released.is_some());
        assert_eq!(
            OperationStatus::new(&fx.store, &fx.profile)
                .recovery_run_view(id, 1, NOW)
                .unwrap()
                .unwrap()
                .state,
            RecoveryRunState::Resolved
        );
    }

    /// The full dispatch pass hands the checked decision its driver commits
    /// to the caller's batch.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn flow_batches_keep_dispatch_decisions() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let id = unknown_with(&mut fx, 1, NOW / 1_000 - 10, vec![]).id();
        bind_source(&mut fx);
        fx.rewrite(|wire| {
            wire.operations.as_mut().unwrap().records[0].attempts[0].send_by_ms = NOW;
        });
        let primary = endpoint(7, NOW / 1_000).await;
        let oracle = endpoint(8, NOW / 1_000).await;
        serve_absence(&primary, 7).await;
        serve_absence(&oracle, 8).await;
        let primary_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let (writer, _) = crate::checked::fixtures::keyed_writer(&fx.profile.audit_log_path);
        let mut committed = CommittedBatch::default();
        let pass = crate::submission_flow::reconcile_pass_committed(
            &fx.profile,
            &fx.store,
            &primary_client,
            Some(&oracle_client),
            None,
            NOW,
            || Ok(Arc::clone(&writer)),
            &mut committed,
        )
        .await;
        assert!(
            matches!(
                pass,
                crate::submission_flow::ReconcilePass::Recovered { .. }
            ),
            "{pass:?}"
        );
        assert_eq!(fx.record(id).state, OperationState::NotIncluded);
        let edges: Vec<_> = committed
            .into_iter()
            .map(|edge| (edge.operation_id(), edge.state(), edge.attempt_index()))
            .collect();
        assert_eq!(edges, vec![(id, OperationState::NotIncluded, Some(1))]);
    }

    /// A release write refusal on the status path logs the root code and the
    /// verified progress, and the status lookup still answers.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_status_logs_a_driver_refusal_and_answers() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::store::COMMIT_FAULT_AFTER_COUNTER;
        let mut fx = Fx::new();
        let id = unknown_with(&mut fx, 1, NOW / 1_000 - 10, vec![]).id();
        bind_source(&mut fx);
        let snapshot = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap();
        let ExposureIdentity::Classic { tx_hash, .. } = snapshot[0].exposure else {
            panic!("classic attempt required")
        };
        let primary = endpoint(7, NOW / 1_000).await;
        let oracle = endpoint(8, NOW / 1_000).await;
        serve_absence(&primary, 7).await;
        serve_absence(&oracle, 8).await;
        let primary_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let (writer, _) = crate::checked::fixtures::keyed_writer(&fx.profile.audit_log_path);
        let receipt_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let home = receipt_sandbox.path();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home);
        let (warnings, guard) = stellar_agent_test_support::WarningCapture::capture(None);
        let result = {
            let _armed = super::driver_tests::arm_write_fault(2, COMMIT_FAULT_AFTER_COUNTER);
            crate::submission_flow::transaction_status(
                crate::submission_flow::StatusRequest {
                    profile: &fx.profile,
                    profile_name: "ops",
                    tx_hash: &stellar_agent_core::hex::encode(&tx_hash),
                    window: &fx.store,
                    client: &primary_client,
                    oracle: Some(&oracle_client),
                    retry_recovery: false,
                    surface: RecoverySurface::CliStatus,
                },
                || Ok(home.join("approvals")),
                || Ok(Arc::clone(&writer)),
            )
            .await
        };
        drop(guard);
        let result = result.unwrap();
        assert_eq!(result.chain_status, "UNKNOWN");
        assert_eq!(
            result.recovery.refusal.as_ref().map(|r| r.code),
            Some("submission.record_unavailable")
        );
        let seen = warnings.seen();
        let logged = seen
            .iter()
            .find(|fields| {
                fields.get("message").map(String::as_str)
                    == Some(
                        "transaction status: recovery refused; completed work remains committed",
                    )
            })
            .unwrap_or_else(|| panic!("the status warning is logged: {seen:?}"));
        assert!(
            logged
                .get("code")
                .is_some_and(|code| code.contains("submission.record_unavailable")),
            "{logged:?}"
        );
        assert!(
            logged.get("error").is_some_and(|error| {
                error.contains("selected sequences: 1 released, 0 held, 0 unavailable")
            }),
            "{logged:?}"
        );
        assert!(fx.record(id).attempts[0].sequence_released.is_some());
    }

    /// A refused writer acquisition is cached: no later status step acquires
    /// again, recovery sends nothing, and the status lookup still answers.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_status_caches_a_writer_refusal() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let id = unknown_with(&mut fx, 1, NOW / 1_000 - 10, vec![]).id();
        bind_source(&mut fx);
        let snapshot = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap();
        let ExposureIdentity::Classic { tx_hash, .. } = snapshot[0].exposure else {
            panic!("classic attempt required")
        };
        let primary = endpoint(7, NOW / 1_000).await;
        let oracle = endpoint(8, NOW / 1_000).await;
        serve_absence(&primary, 7).await;
        serve_absence(&oracle, 8).await;
        let primary_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let receipt_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let home = receipt_sandbox.path();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home);
        // The drain owes one row, so it asks for the writer and gets the
        // cached refusal.
        let decision_id = owe_one_accounting_expiry(&fx);
        let before = std::fs::read(fx.store.path()).unwrap();
        let calls = std::cell::Cell::new(0);
        let result = crate::submission_flow::transaction_status(
            crate::submission_flow::StatusRequest {
                profile: &fx.profile,
                profile_name: "ops",
                tx_hash: &stellar_agent_core::hex::encode(&tx_hash),
                window: &fx.store,
                client: &primary_client,
                oracle: Some(&oracle_client),
                retry_recovery: false,
                surface: RecoverySurface::CliStatus,
            },
            || Ok(home.join("approvals")),
            || {
                calls.set(calls.get() + 1);
                Err(WalletError::Submission(
                    stellar_agent_core::error::SubmissionError::RecordUnavailable {
                        detail: "writer refused".to_owned(),
                    },
                ))
            },
        )
        .await
        .unwrap();
        assert_eq!(result.chain_status, "UNKNOWN");
        assert_eq!(
            result.recovery.refusal.as_ref().map(|r| r.code),
            Some("submission.record_unavailable")
        );
        assert_eq!(rpc_request_count(&primary, "getTransaction").await, 0);
        assert_eq!(calls.get(), 1);
        assert_eq!(rpc_request_count(&oracle, "getTransaction").await, 0);
        assert_eq!(std::fs::read(fx.store.path()).unwrap(), before);
        assert!(fx.record(id).attempts[0].recovery_run.is_none());
        assert_eq!(
            fx.store
                .owed_accounting_expiries(&fx.profile)
                .unwrap()
                .unacknowledged
                .iter()
                .map(|owed| owed.as_str().to_owned())
                .collect::<Vec<_>>(),
            [decision_id]
        );
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_status_labels_missing_sequence_evidence() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        use super::super::operations::tests::{Checked, historical_without};
        let mut fx = Fx::new();
        historical_without(&mut fx, 1, Checked::NotIncluded, "submission_ledger");
        let unknown = unknown_named(&mut fx, 2).id();
        let hash = [1 ^ 0x80; 32];
        fx.rewrite(|wire| {
            let record = wire
                .operations
                .as_mut()
                .unwrap()
                .records
                .iter_mut()
                .find(|record| record.id == unknown)
                .unwrap();
            let ExposureIdentity::Classic { tx_hash, .. } =
                &mut record.attempts[0].exposure.as_mut().unwrap().identity
            else {
                panic!("classic attempt required");
            };
            *tx_hash = hash;
            // The untimed attempt is due at its send-by time.
            record.attempts[0].send_by_ms = NOW;
        });
        assert_eq!(
            OperationStatus::new(&fx.store, &fx.profile)
                .outcome_snapshot(Some(&hash))
                .unwrap()
                .len(),
            1
        );
        let server = endpoint(7, NOW / 1000).await;
        mount(&server, "getTransaction", json!({"status":"NOT_FOUND", "latestLedger":7,
            "oldestLedger":1, "latestLedgerCloseTime":(NOW/1000).to_string(), "oldestLedgerCloseTime":"1"})).await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let writer = crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let (warnings, guard) = stellar_agent_test_support::WarningCapture::capture(None);
        let answer = crate::submission_flow::transaction_status(
            crate::submission_flow::StatusRequest {
                profile: &fx.profile,
                profile_name: "ops",
                tx_hash: &stellar_agent_core::hex::encode(&hash),
                window: &fx.store,
                client: &client,
                oracle: None,
                retry_recovery: false,
                surface: RecoverySurface::CliStatus,
            },
            || Ok(home.path().join("approvals")),
            || Ok(Arc::clone(&writer)),
        )
        .await
        .unwrap();
        drop(guard);
        // The same hash has an authenticated non-inclusion decision even
        // though its receipt lacks the submission ledger needed for repair.
        assert_eq!(answer.chain_status, "NOT_FOUND");
        assert_eq!(rpc_request_count(&server, "getTransaction").await, 0);
        let seen = warnings.seen();
        let repair = seen
            .iter()
            .find(|fields| {
                fields.get("message").is_some_and(|message| {
                    message.starts_with("transaction status: checked receipt repair refused")
                })
            })
            .unwrap();
        assert_eq!(
            repair.get("sequence_recovery").map(String::as_str),
            Some("\"evidence missing\"")
        );
        assert!(
            repair
                .get("detail")
                .unwrap()
                .contains("missing_projection_fact:submission_ledger")
        );
    }

    #[tokio::test]
    async fn recovery_malformed_history_charges_one_request() {
        let server = MockServer::start().await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let shared = SharedObservation {
            report: OperationalReport {
                latest_ledger: 3,
                close_time_unix: NOW / 1_000,
                close_lag_seconds: 0,
            },
            close_ms: NOW,
            oldest: 1,
            read_at: Instant::now(),
        };
        let mut attempt = attempt(10);
        attempt.recovery.primary_cursor = Some(1);
        attempt.recovery.disagreements = 9;
        for defect in 0..6 {
            server.reset().await;
            let mut page = page_json(1, 3, 3, 11);
            match defect {
                0 => page["ledgers"][1]["sequence"] = json!(3),
                1 => page["ledgers"][1]["sequence"] = json!(1),
                2 => page["ledgers"].as_array_mut().unwrap().swap(0, 1),
                3 => page["ledgers"][0]["ledgerCloseTime"] = json!("0"),
                4 => {
                    page["ledgers"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("ledgerCloseTime");
                }
                _ => page["latestLedger"] = json!(4),
            }
            mount(&server, "getLedgers", page).await;
            let mut budget = Budget::new();
            assert!(
                history(&client, &shared, &mut budget, &attempt, true, 3)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                budget.used,
                RecoveryRequests {
                    attempt: 1,
                    shared: 0
                }
            );
            assert_eq!(rpc_request_count(&server, "getLedgers").await, 1);
            let input = evaluate(&attempt, None, None, NOW, "malformed_history").unwrap();
            let recovery = input.recovery.unwrap();
            assert_eq!(recovery.primary_cursor, Some(1));
            assert_eq!(recovery.disagreements, 9);
        }
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_interrupted_attempt_keeps_its_state() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let id = unknown_with(&mut fx, 1, NOW / 1_000 - 10, vec![]).id();
        bind_source(&mut fx);
        fx.recorder()
            .record_evidence(
                id,
                1,
                &EvidenceInput {
                    recovery: Some(RecoveryUpdate {
                        disagreements: 9,
                        ..RecoveryUpdate::default()
                    }),
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        let before = fx.record(id);
        let authorizations = serde_json::to_value(&fx.wire().authorizations).unwrap();
        let primary = endpoint(7, NOW / 1_000).await;
        let oracle = endpoint(8, NOW / 1_000).await;
        serve_absence(&primary, 7).await;
        serve_absence(&oracle, 8).await;
        Mock::given(method("POST"))
            .and(body_partial_json(
                json!({"method":"getLedgers", "params":{"pagination":{"limit":1}}}),
            ))
            .respond_with(move |request: &wiremock::Request| {
                wiremock::Respond::respond(
                    &EchoIdResponder::new(page_json(7, 1, 7, NOW / 1_000)),
                    request,
                )
                .set_delay(PASS_DURATION + Duration::from_secs(1))
            })
            .with_priority(1)
            .mount(&primary)
            .await;
        let primary_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let (writer, _) = crate::checked::fixtures::keyed_writer(&fx.profile.audit_log_path);
        let report = recover_sequences(
            &fx.store,
            &fx.profile,
            EndpointPair::from_clients(&primary_client, Some(&oracle_client)),
            &writer,
            None,
        )
        .await
        .unwrap();
        // The slow ledger read spends one reservation and stores a durable
        // Deadline stop with backoff at the absolute call deadline.
        assert_eq!(report.evaluated, 1);
        assert_eq!(
            report.requests,
            RecoveryRequests {
                attempt: 3,
                shared: 4
            }
        );
        let stop = report.attempts[0].stop.clone().unwrap();
        assert_eq!(
            (stop.reason, stop.stage, stop.roles, stop.class),
            (
                RecoveryStopReason::Deadline,
                RecoveryStage::Target,
                vec![RecoveryRole::Primary],
                RecoveryClass::Automatic
            )
        );
        assert_eq!(stop.earliest_retry_ms, Some(NOW + 30_000));
        let after = fx.record(id);
        assert_eq!(after.state, before.state);
        assert!(after.attempts[0].sequence_released.is_none());
        assert!(after.attempts[0].decision.is_none());
        assert_eq!(
            after.attempts[0].recovery.as_ref().unwrap().disagreements,
            9
        );
        assert_eq!(
            serde_json::to_value(&fx.wire().authorizations).unwrap(),
            authorizations
        );
    }

    pub(super) async fn mount(server: &MockServer, name: &str, answer: serde_json::Value) {
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": name})))
            .respond_with(EchoIdResponder::new(answer))
            .mount(server)
            .await;
    }

    pub(super) async fn endpoint(ledger: u32, close: u64) -> MockServer {
        let server = MockServer::start().await;
        mount(
            &server,
            "getNetwork",
            stellar_agent_test_support::signed_envelope::get_network_result(
                stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
            ),
        )
        .await;
        mount(&server, "getHealth", json!({"status":"healthy", "latestLedger":ledger, "oldestLedger":1, "ledgerRetentionWindow":ledger,"latestLedgerCloseTime":close,"oldestLedgerCloseTime":1})).await;
        mount(
            &server,
            "getLatestLedger",
            json!({"id":"00".repeat(32), "protocolVersion":23, "sequence":ledger}),
        )
        .await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method":"getLedgers"})))
            .respond_with(ledgers_responder(ledger, close))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn run_records_preserve_driver_requests_and_evidence_bytes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use super::super::operations::tests::unknown_with;
        for shape in ["absent", "opaque", "running", "stopped", "exhausted"] {
            let mut fx = Fx::new();
            let id = unknown_with(&mut fx, 1, NOW / 1000 - 10, vec![]).id();
            let selected = OperationStatus::new(&fx.store, &fx.profile)
                .outcome_snapshot(None)
                .unwrap()
                .remove(0);
            let mut run = json!({"version":1,
                "exposure":recovery_exposure_digest(id,1,&selected.exposure).unwrap(),
                "phase":"running", "run_started_ms":NOW, "run_deadline_ms":NOW+20000,
                "automatic_runs":1, "consecutive_stops":0});
            if shape == "stopped" {
                run["phase"] = json!("stopped");
                run["consecutive_stops"] = json!(1);
                run["stop"] = json!({"reason":"missing_field","stage":"hash","method":"get_transaction",
                    "roles":["primary"],"ledger":null,"target":null,"stopped_at_ms":NOW,"class":"automatic","earliest_retry_ms":NOW+30000});
            }
            if shape == "exhausted" {
                run["automatic_runs"] = json!(16);
                run["consecutive_stops"] = json!(15);
            }
            let raw = if shape == "opaque" {
                "{ \"version\":99,\"v\":1,\"v\":2 }".to_owned()
            } else {
                run.to_string()
            };
            if shape != "absent" {
                fx.rewrite(|wire| {
                    wire.operations.as_mut().unwrap().records[0].attempts[0].recovery_run =
                        Some(serde_json::from_str(&raw).unwrap())
                });
            }
            bind_source(&mut fx);
            // The stopped run is due at its automatic retry time.
            let driven = matches!(shape, "absent" | "stopped");
            if shape == "stopped" {
                fx.clock.set(NOW + 30_000);
            }
            let before = std::fs::read(fx.store.path()).unwrap();
            let primary = endpoint(7, NOW / 1000).await;
            let oracle = endpoint(8, NOW / 1000).await;
            serve_absence(&primary, 7).await;
            serve_absence(&oracle, 8).await;
            let left = StellarRpcClient::new(&primary.uri()).unwrap();
            let right = StellarRpcClient::new(&oracle.uri()).unwrap();
            let writer =
                crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
            let report = recover_sequences(
                &fx.store,
                &fx.profile,
                EndpointPair::from_clients(&left, Some(&right)),
                &writer,
                None,
            )
            .await
            .unwrap();
            if driven {
                assert_eq!(
                    report.requests,
                    RecoveryRequests {
                        attempt: 6,
                        shared: 4
                    },
                    "{shape}"
                );
                assert_eq!(report.evaluated, 1, "{shape}");
                assert!(
                    fx.record(id).attempts[0].sequence_released.is_some(),
                    "{shape}"
                );
                let after = fx.record(id).attempts[0].recovery_run.clone().unwrap();
                let after = serde_json::to_value(after).unwrap();
                assert_eq!(
                    after["automatic_runs"],
                    if shape == "absent" { 1 } else { 2 },
                    "{shape}"
                );
                for server in [&primary, &oracle] {
                    assert_eq!(
                        methods(server).await,
                        [
                            "getNetwork",
                            "getHealth",
                            "getTransaction",
                            "getLedgers",
                            "getLedgerEntries"
                        ],
                        "{shape}"
                    );
                }
            } else {
                // Opaque, live running and exhausted runs are not runnable.
                assert_eq!(report.requests, RecoveryRequests::default(), "{shape}");
                assert_eq!(report.evaluated, 0, "{shape}");
                assert!(
                    fx.record(id).attempts[0].sequence_released.is_none(),
                    "{shape}"
                );
                assert_eq!(
                    serde_json::to_string(&fx.record(id).attempts[0].recovery_run.clone()).unwrap(),
                    raw,
                    "{shape}"
                );
                assert_eq!(std::fs::read(fx.store.path()).unwrap(), before, "{shape}");
                assert!(methods(&primary).await.is_empty(), "{shape}");
                assert!(methods(&oracle).await.is_empty(), "{shape}");
            }
        }
    }

    /// Answers `getLedgers` from the requested start ledger and refuses a
    /// start beyond `latest`, as an RPC endpoint does.
    fn ledgers_responder(
        latest: u32,
        close: u64,
    ) -> impl Fn(&wiremock::Request) -> wiremock::ResponseTemplate + Send + Sync {
        move |request: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let start = body["params"]["startLedger"]
                .as_u64()
                .map_or(latest, |start| u32::try_from(start).unwrap());
            let limit = body["params"]["pagination"]["limit"]
                .as_u64()
                .map_or(1, |limit| u32::try_from(limit).unwrap());
            let answer = if start == 0 || start > latest {
                json!({"jsonrpc":"2.0", "id":body["id"], "error":{
                    "code":-32600, "message":"startLedger must be at most the latest ledger"}})
            } else {
                json!({"jsonrpc":"2.0", "id":body["id"],
                    "result":page_json(start, limit.min(latest - start + 1), latest, close)})
            };
            wiremock::ResponseTemplate::new(200).set_body_json(answer)
        }
    }

    /// The `startLedger` of every `getLedgers` request `server` receives.
    async fn requested_starts(server: &MockServer) -> Vec<u64> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter_map(|request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).ok()?;
                (body["method"] == "getLedgers")
                    .then(|| body["params"]["startLedger"].as_u64())
                    .flatten()
            })
            .collect()
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_pair_construction_sends_nothing_and_verifies_each_identity_once() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let primary = endpoint(7, NOW / 1_000).await;
        let oracle = endpoint(8, NOW / 1_000).await;
        let secondary = endpoint(9, NOW / 1_000).await;
        let client = StellarRpcClient::new(&primary.uri()).unwrap();
        let mut profile = Profile::builder_mainnet_named(
            "recovery",
            "https://primary.example",
            "signer",
            "account",
            "nonce",
            "account",
        )
        .build();
        profile.oracle_provider_url = Some("https://oracle.example".parse().unwrap());
        let context = crate::NetworkContext::from_profile(&profile)
            .with_secondary(Some("https://secondary.example".to_owned()))
            .with_test_transport_routes(&[
                ("oracle.example", &oracle.uri()),
                ("secondary.example", &secondary.uri()),
            ]);
        // Both stages pair the caller's primary with this oracle source.
        let oracle_client = context.oracle_client(&profile).unwrap();
        let pair = EndpointPair::from_clients(&client, oracle_client.as_ref());
        assert!(primary.received_requests().await.unwrap().is_empty());
        assert!(oracle.received_requests().await.unwrap().is_empty());
        let mut budget = Budget::new();
        pair.verify(crate::endpoint_identity::MAINNET_REQUIREMENTS, &mut budget)
            .await
            .unwrap();
        assert_eq!(budget.used.shared, 2);
        assert_eq!(rpc_request_count(&primary, "getNetwork").await, 1);
        assert_eq!(rpc_request_count(&oracle, "getNetwork").await, 1);
        assert!(secondary.received_requests().await.unwrap().is_empty());
        for identity in [
            json!({"passphrase":"wrong", "protocolVersion":29}),
            json!({"passphrase":stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE, "protocolVersion":1}),
        ] {
            oracle.reset().await;
            mount(&oracle, "getNetwork", identity).await;
            assert!(
                pair.verify(
                    crate::endpoint_identity::MAINNET_REQUIREMENTS,
                    &mut Budget::new()
                )
                .await
                .is_err()
            );
            assert_eq!(rpc_request_count(&oracle, "getNetwork").await, 1);
        }
        oracle.reset().await;
        let calls = std::sync::atomic::AtomicUsize::new(0);
        Mock::given(method("POST"))
            .respond_with(move |request: &wiremock::Request| {
                if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    wiremock::ResponseTemplate::new(500)
                } else {
                    wiremock::Respond::respond(
                        &EchoIdResponder::new(
                            stellar_agent_test_support::signed_envelope::get_network_result(
                                stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
                            ),
                        ),
                        request,
                    )
                }
            })
            .mount(&oracle)
            .await;
        let (evaluations, _, requests, _) = public_outcomes_fixture(&pair, &[attempt(10)], NOW)
            .await
            .unwrap();
        assert_eq!(
            requests,
            RecoveryRequests {
                attempt: 0,
                shared: 2
            }
        );
        // A failed identity read reserves and releases nothing.
        assert!(evaluations.is_empty());
        assert_eq!(rpc_request_count(&oracle, "getNetwork").await, 1);

        use stellar_agent_core::profile::{ProtectionSetting, caip2::TESTNET_PASSPHRASE};
        let dir = tempfile::TempDir::new().unwrap();
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let build = |setting| {
            Profile::builder_testnet_named("retained-pair", "s", "a", "n", "a")
                .protections(setting)
                .build()
        };
        let mut fx = Fx::with_profile(dir, build(ProtectionSetting::MainnetEquivalent), None);
        unknown_named(&mut fx, 1);
        fx.profile = build(ProtectionSetting::Standard);
        let retained = OperationStatus::new(&fx.store, &fx.profile)
            .recovery_requirements(None)
            .unwrap()
            .unwrap();
        assert!(retained.is_protected());
        assert!(!fx.profile.protection_requirements().is_protected());
        for bad_primary in [false, true] {
            for identity in [
                json!({"passphrase":TESTNET_PASSPHRASE, "protocolVersion":1}),
                json!({"passphrase":stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE, "protocolVersion":30}),
            ] {
                primary.reset().await;
                oracle.reset().await;
                let good = stellar_agent_test_support::signed_envelope::get_network_result(
                    TESTNET_PASSPHRASE,
                );
                mount(
                    &primary,
                    "getNetwork",
                    if bad_primary {
                        identity.clone()
                    } else {
                        good.clone()
                    },
                )
                .await;
                mount(
                    &oracle,
                    "getNetwork",
                    if bad_primary { good } else { identity },
                )
                .await;
                let mut budget = Budget::new();
                assert!(matches!(
                    pair.verify(retained, &mut budget).await,
                    Err(IdentityFailure::Refused(_))
                ));
                assert_eq!(budget.used.shared, if bad_primary { 1 } else { 2 });
                assert_eq!(rpc_request_count(&primary, "getNetwork").await, 1);
                assert_eq!(
                    rpc_request_count(&oracle, "getNetwork").await,
                    usize::from(!bad_primary)
                );
            }
        }
    }

    #[tokio::test]
    async fn recovery_transient_health_failure_charges_one_request() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(wiremock::ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let mut budget = Budget::new();
        assert!(shared_observation(&client, &mut budget, NOW).await.is_err());
        assert_eq!(budget.used.shared, 1);
        assert_eq!(rpc_request_count(&server, "getHealth").await, 1);
        assert!(
            crate::operational::operational_check_single(
                &client,
                Instant::now() + Duration::from_millis(100)
            )
            .await
            .is_err()
        );
        assert_eq!(rpc_request_count(&server, "getHealth").await, 2);
    }

    #[tokio::test]
    async fn compact_health_has_no_metadata_dependency() {
        let server = endpoint(7, NOW / 1_000).await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method":"getLatestLedger"})))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_string("x".repeat(11 * 1024 * 1024)),
            )
            .with_priority(1)
            .mount(&server)
            .await;
        let observed = shared_observation(&client, &mut Budget::new(), NOW).await;
        assert!(
            observed.is_ok(),
            "compact health must not read ledger metadata"
        );
        assert_eq!(methods(&server).await, ["getHealth"]);
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn singleton_history_cannot_grant_complete_history_proof() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let primary = endpoint(60, NOW / 1000).await;
        let oracle = endpoint(61, NOW / 1000).await;
        for (server, ledger) in [(&primary, 60), (&oracle, 61)] {
            mount(server, "getTransaction", json!({"status":"NOT_FOUND", "oldestLedger":1,
                "latestLedger":ledger, "oldestLedgerCloseTime":"1", "latestLedgerCloseTime":NOW/1000})).await;
        }
        let left = StellarRpcClient::new(&primary.uri()).unwrap();
        let right = StellarRpcClient::new(&oracle.uri()).unwrap();
        let mut attempt = exposed(true);
        attempt.account = None;
        let (evaluations, _, _, failure) = public_outcomes_fixture(
            &EndpointPair::from_clients(&left, Some(&right)),
            &[attempt],
            NOW,
        )
        .await
        .unwrap();
        assert_eq!(evaluations.len(), 1);
        assert!(
            evaluations[0].decision.is_none(),
            "unpaired singles cannot release a debit through history"
        );
        assert_eq!(failure.unwrap().reason, RecoveryReason::CoverageRequired);
    }

    #[tokio::test]
    async fn health_shape_and_freshness() {
        for defect in 0..10 {
            let server = MockServer::start().await;
            let mut health = json!({"status":"healthy", "latestLedger":7, "oldestLedger":1,
                "ledgerRetentionWindow":7, "latestLedgerCloseTime":NOW/1000, "oldestLedgerCloseTime":1});
            match defect {
                0 => {
                    health
                        .as_object_mut()
                        .unwrap()
                        .remove("latestLedgerCloseTime");
                }
                1 => health["oldestLedger"] = json!(0),
                2 => health["oldestLedger"] = json!(8),
                3 => health["ledgerRetentionWindow"] = json!(0),
                4 => health["status"] = json!("unhealthy"),
                5 => health["oldestLedgerCloseTime"] = json!(0),
                6 => health["oldestLedgerCloseTime"] = json!(NOW / 1000 + 1),
                7 => health["latestLedgerCloseTime"] = json!(NOW / 1000 - 61),
                8 => health["latestLedgerCloseTime"] = json!(NOW / 1000 + 61),
                _ => {
                    health
                        .as_object_mut()
                        .unwrap()
                        .remove("oldestLedgerCloseTime");
                }
            }
            mount(&server, "getHealth", health).await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let mut budget = Budget::new();
            assert!(
                shared_observation(&client, &mut budget, NOW).await.is_err(),
                "invalid health {defect}"
            );
            assert_eq!(
                budget.failure.unwrap().reason,
                if matches!(defect, 0 | 1 | 2 | 3 | 5 | 6 | 9) {
                    RecoveryReason::MissingField
                } else {
                    RecoveryReason::Lagging
                },
                "invalid health {defect}"
            );
            assert_eq!(methods(&server).await, ["getHealth"]);
        }
        let server = endpoint(7, NOW / 1000).await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let mut observed = shared_observation(&client, &mut Budget::new(), NOW)
            .await
            .unwrap();
        observed.read_at = Instant::now() - OBSERVATION_AGE - Duration::from_millis(1);
        assert!(observed.stale());
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_unadmissible_health_reports_lagging() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = endpoint(7, NOW / 1000 - 61).await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let (evaluations, _, _, missing) = public_outcomes_fixture(
            &EndpointPair::from_clients(&client, Some(&client)),
            &[attempt(10)],
            NOW,
        )
        .await
        .unwrap();
        // The prefix refusal reserves and releases nothing.
        assert!(evaluations.is_empty());
        assert_eq!(
            missing,
            Some(RecoveryFailure {
                reason: RecoveryReason::Lagging,
                endpoint: RecoveryEndpoint::Primary,
                method: RecoveryMethod::GetHealth,
                ledger: None,
            })
        );
        assert_eq!(
            methods(&server).await,
            ["getNetwork", "getNetwork", "getHealth"]
        );
    }

    fn unmatched_release_fixture() -> (Fx, OperationId, String) {
        use super::super::operations::tests::unknown_with;

        let mut fx = Fx::new();
        let id = unknown_with(&mut fx, 1, NOW / 1000 - 1, vec![]).id();
        let account = stellar_agent_test_support::signed_envelope::account_id_for_seed([1; 32]);
        fx.rewrite(|wire| {
            let auth = &mut wire.authorizations[0];
            let super::super::DomainBinding::Transaction { source, .. } = &mut auth.binding else {
                panic!("classic binding required");
            };
            *source = account.clone();
            auth.native_reservation = Some(super::super::NativeReservation {
                debit_stroops: 25,
                fee_stroops: 100,
            });
        });
        fx.recorder()
            .record_evidence(
                id,
                1,
                &EvidenceInput {
                    sequence_released: Some(SequenceReleaseInput {
                        primary_ledger: 50,
                        witness_ledger: 51,
                        min_close_time_ms: NOW,
                    }),
                    ..EvidenceInput::default()
                },
            )
            .unwrap();
        fx.clock.set(NOW + 5_000);
        (fx, id, account)
    }

    async fn unmatched_release_endpoints(account: &str, tips: [u32; 2]) -> [MockServer; 2] {
        let servers = [
            endpoint(tips[0], NOW / 1000).await,
            endpoint(tips[1], NOW / 1000).await,
        ];
        for (server, tip) in servers.iter().zip(tips) {
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method":"getHealth"})))
                .respond_with(EchoIdResponder::new(json!({
                    "status":"healthy", "latestLedger":tip, "oldestLedger":tip,
                    "ledgerRetentionWindow":1,
                    "latestLedgerCloseTime":NOW/1000, "oldestLedgerCloseTime":NOW/1000
                })))
                .with_priority(1)
                .mount(server)
                .await;
            mount(
                server,
                "getTransaction",
                json!({
                    "status":"NOT_FOUND", "oldestLedger":1, "latestLedger":tip, "oldestLedgerCloseTime":1, "latestLedgerCloseTime":NOW/1000
                }),
            )
            .await;
            let mut answer =
                stellar_agent_test_support::signed_envelope::ledger_entries_result_for(&[account]);
            answer["latestLedger"] = json!(tip);
            mount(server, "getLedgerEntries", answer).await;
        }
        servers
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_unmatched_stored_release_keeps_debit_when_target_unreadable() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let (fx, id, account) = unmatched_release_fixture();
        let attempts = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap();
        assert!(
            classify_non_inclusion(
                &attempts[0],
                &[absent(1, 60), absent(1, 59)],
                Some(&accounts(0, 0, (60, 59))),
                None
            )
            .is_err()
        );
        assert_eq!(
            OperationStatus::new(&fx.store, &fx.profile)
                .outcome_snapshot(None)
                .unwrap()
                .len(),
            1
        );
        let ExposureIdentity::Classic {
            envelope_sha256, ..
        } = attempts[0].exposure
        else {
            panic!("classic exposure required");
        };
        assert!(
            !OperationStatus::new(&fx.store, &fx.profile)
                .sequence_released_unlocked(
                    &stellar_agent_core::profile::receipt::AttemptRef::EnvelopeHash(
                        envelope_sha256
                    )
                )
                .unwrap()
        );
        let [primary, oracle] = unmatched_release_endpoints(&account, [60, 59]).await;
        let left = StellarRpcClient::new(&primary.uri()).unwrap();
        let right = StellarRpcClient::new(&oracle.uri()).unwrap();
        let (evaluations, _, _, missing) =
            public_outcomes_on(&fx, &EndpointPair::from_clients(&left, Some(&right)))
                .await
                .unwrap();
        assert_eq!(evaluations.len(), 1);
        assert!(evaluations[0].decision.is_none());
        assert!(evaluations[0].input.sequence_released.is_none());
        assert_eq!(
            missing,
            Some(RecoveryFailure {
                reason: RecoveryReason::Lagging,
                endpoint: RecoveryEndpoint::Primary,
                method: RecoveryMethod::GetLedgers,
                ledger: Some(59),
            })
        );
        assert_eq!(requested_starts(&primary).await, Vec::<u64>::new());
        assert_eq!(requested_starts(&oracle).await, [59]);
        assert_eq!(
            evaluations[0].stop.as_ref().unwrap().class,
            RecoveryClass::Automatic
        );
        assert_eq!(fx.record(id).state, OperationState::SentOutcomeUnknown);
        let release = fx.record(id).attempts[0].sequence_released.clone().unwrap();
        assert_eq!((release.primary_ledger, release.witness_ledger), (50, 51));
        assert_eq!(
            OperationStatus::new(&fx.store, &fx.profile)
                .native_reserved_stroops(None)
                .unwrap(),
            125
        );
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_unmatched_stored_release_reads_target_once_then_decides() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let (fx, id, account) = unmatched_release_fixture();
        let writer = crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
        for pass in 0..3 {
            let [primary, oracle] = unmatched_release_endpoints(&account, [60, 60]).await;
            let left = StellarRpcClient::new(&primary.uri()).unwrap();
            let right = StellarRpcClient::new(&oracle.uri()).unwrap();
            let (evaluations, _, requests, missing) = public_outcomes_with_writer(
                &fx,
                &EndpointPair::from_clients(&left, Some(&right)),
                &writer,
            )
            .await
            .unwrap();
            assert!(missing.is_none());
            assert_eq!(evaluations.len(), usize::from(pass == 0));
            assert_eq!(
                requests,
                if pass == 0 {
                    RecoveryRequests {
                        shared: 4,
                        attempt: 6,
                    }
                } else {
                    RecoveryRequests::default()
                }
            );
            let starts: Vec<u64> = if pass == 0 { vec![60] } else { vec![] };
            assert_eq!(requested_starts(&primary).await, starts);
            assert_eq!(requested_starts(&oracle).await, starts);
            if let Some(evaluation) = evaluations.first() {
                assert!(matches!(
                    evaluation.decision,
                    Some((
                        DecidedTransition::NotIncluded(NotIncludedProof::AccountSequence { .. }),
                        _,
                        _
                    ))
                ));
            }
            let record = fx.record(id);
            let release = record.attempts[0].sequence_released.as_ref().unwrap();
            assert_eq!((release.primary_ledger, release.witness_ledger), (60, 60));
            assert_eq!(record.state, OperationState::NotIncluded);
            assert_eq!(
                OperationStatus::new(&fx.store, &fx.profile)
                    .native_reserved_stroops(None)
                    .unwrap(),
                0
            );
            assert_eq!(
                fx.sink
                    .entries
                    .iter()
                    .filter(|entry| matches!(
                        entry.event_kind,
                        EventKind::OperationEvidence {
                            sequence_released: true,
                            ..
                        }
                    ))
                    .count(),
                1
            );
            let audit = std::fs::read_to_string(&fx.profile.audit_log_path).unwrap();
            assert_eq!(
                audit
                    .lines()
                    .filter(|line| line.contains("\"sequence_released\":true"))
                    .count(),
                1
            );
            let view = OperationStatus::new(&fx.store, &fx.profile)
                .recovery_run_view(id, 1, NOW + 5_000)
                .unwrap()
                .unwrap();
            assert_eq!(view.state, RecoveryRunState::Resolved);
            assert_eq!(view.effective_stops, 0);
        }
    }

    #[test]
    fn recovery_sequence_release_requires_matching_ledger_and_close() {
        for (ledger, close) in [(9, 11), (7, 12)] {
            let input = evaluate(
                &attempt(10),
                Some(&deciding(7, 11, 10)),
                Some(&deciding(ledger, close, 10)),
                NOW,
                "pending",
            )
            .unwrap();
            assert!(input.sequence_released.is_none());
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_not_found_without_latest_records_missing_field() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for missing_primary in [false, true] {
            let primary = endpoint(60, NOW / 1000).await;
            let oracle = endpoint(60, NOW / 1000).await;
            for (server, missing) in [(&primary, missing_primary), (&oracle, !missing_primary)] {
                let mut answer = json!({"status":"NOT_FOUND", "oldestLedger":1, "latestLedger":60, "oldestLedgerCloseTime":1, "latestLedgerCloseTime":NOW/1000});
                if missing {
                    answer.as_object_mut().unwrap().remove("latestLedger");
                }
                mount(server, "getTransaction", answer).await;
            }
            let left = StellarRpcClient::new(&primary.uri()).unwrap();
            let right = StellarRpcClient::new(&oracle.uri()).unwrap();
            let (evaluations, _, requests, missing) = public_outcomes_fixture(
                &EndpointPair::from_clients(&left, Some(&right)),
                &[exposed(true)],
                NOW,
            )
            .await
            .unwrap();
            assert_eq!(evaluations.len(), 1);
            assert!(evaluations[0].decision.is_none());
            assert!(evaluations[0].input.sequence_released.is_none());
            assert_eq!(
                evaluations[0]
                    .input
                    .recovery
                    .as_ref()
                    .unwrap()
                    .diagnostic
                    .as_deref(),
                Some(MISSING_FIELD)
            );
            let expected = RecoveryFailure {
                reason: RecoveryReason::MissingField,
                endpoint: if missing_primary {
                    RecoveryEndpoint::Primary
                } else {
                    RecoveryEndpoint::Oracle
                },
                method: RecoveryMethod::GetTransaction,
                ledger: None,
            };
            assert_eq!(missing, Some(expected));
            let report = RecoveryReport {
                requests,
                evaluated: evaluations.len(),
                missing,
                attempts: Vec::new(),
                refusal: None,
                subject: None,
            };
            assert!(
                matches!(report.require_evidence(), Err(RecoveryError::NeedsEvidence(failure)) if failure == expected)
            );
        }
    }

    async fn account_recovery_fixture(
        primary_account: serde_json::Value,
        account: String,
    ) -> (Vec<Evaluated>, Option<RecoveryFailure>) {
        let primary = endpoint(60, NOW / 1000).await;
        let oracle = endpoint(60, NOW / 1000).await;
        for server in [&primary, &oracle] {
            mount(
                server,
                "getTransaction",
                json!({"status":"NOT_FOUND", "oldestLedger":1, "latestLedger":60, "oldestLedgerCloseTime":1, "latestLedgerCloseTime":NOW/1000}),
            )
            .await;
        }
        mount(&primary, "getLedgerEntries", primary_account).await;
        let mut valid =
            stellar_agent_test_support::signed_envelope::ledger_entries_result_for(&[&account]);
        valid["latestLedger"] = json!(60);
        mount(&oracle, "getLedgerEntries", valid).await;
        let left = StellarRpcClient::new(&primary.uri()).unwrap();
        let right = StellarRpcClient::new(&oracle.uri()).unwrap();
        let mut attempt = exposed(true);
        attempt.account = Some(account);
        let (evaluations, _, _, failure) = public_outcomes_fixture(
            &EndpointPair::from_clients(&left, Some(&right)),
            &[attempt],
            NOW,
        )
        .await
        .unwrap();
        assert_eq!(evaluations.len(), 1);
        (evaluations, failure)
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_account_read_below_its_health_tip_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let account = stellar_agent_test_support::signed_envelope::account_id_for_seed([1; 32]);
        for latest in [60, 55] {
            let mut answer =
                stellar_agent_test_support::signed_envelope::ledger_entries_result_for(&[&account]);
            answer["latestLedger"] = json!(latest);
            let (evaluations, failure) = account_recovery_fixture(answer, account.clone()).await;
            if latest == 60 {
                assert!(matches!(
                    evaluations[0].decision,
                    Some((
                        DecidedTransition::NotIncluded(NotIncludedProof::AccountSequence { .. }),
                        _,
                        _
                    ))
                ));
                assert!(failure.is_none());
            } else {
                assert!(evaluations[0].decision.is_none());
                assert!(evaluations[0].input.sequence_released.is_none());
                assert_eq!(
                    failure,
                    Some(RecoveryFailure {
                        reason: RecoveryReason::AccountUnavailable,
                        endpoint: RecoveryEndpoint::Primary,
                        method: RecoveryMethod::GetLedgerEntries,
                        ledger: None
                    })
                );
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_missing_and_undecodable_accounts_keep_their_reasons() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let account = stellar_agent_test_support::signed_envelope::account_id_for_seed([1; 32]);
        for missing in [true, false] {
            let mut answer =
                stellar_agent_test_support::signed_envelope::ledger_entries_result_for(&[&account]);
            answer["latestLedger"] = json!(60);
            let reason = if missing {
                answer["entries"] = json!([]);
                RecoveryReason::AccountUnavailable
            } else {
                answer["entries"][0]["xdr"] = json!("invalid");
                RecoveryReason::MissingField
            };
            let (evaluations, failure) = account_recovery_fixture(answer, account.clone()).await;
            assert!(evaluations[0].decision.is_none());
            assert!(evaluations[0].input.sequence_released.is_none());
            assert_eq!(
                failure,
                Some(RecoveryFailure {
                    reason,
                    endpoint: RecoveryEndpoint::Primary,
                    method: RecoveryMethod::GetLedgerEntries,
                    ledger: None
                })
            );
        }
    }

    async fn streamed_response(truncated: bool) -> (StellarRpcClient, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client =
            StellarRpcClient::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut buffer = [0; 4096];
            let request: serde_json::Value = loop {
                let count = stream.read(&mut buffer).await.unwrap();
                assert_ne!(count, 0);
                bytes.extend_from_slice(&buffer[..count]);
                if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n")
                    && let Ok(request) = serde_json::from_slice(&bytes[end + 4..])
                {
                    break request;
                }
            };
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
            let body = serde_json::to_vec(&json!({"jsonrpc":"2.0", "id":request["id"],
                "result":{"status":"NOT_FOUND", "padding":"x".repeat(if truncated { 100 } else { 11 * 1024 * 1024 })}})).unwrap();
            if truncated {
                stream.write_all(b"1000\r\n{").await.unwrap();
                return;
            }
            for chunk in body.chunks(16 * 1024) {
                let header = format!("{:x}\r\n", chunk.len());
                if stream.write_all(header.as_bytes()).await.is_err()
                    || stream.write_all(chunk).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                {
                    return;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        });
        (client, task)
    }

    #[tokio::test]
    async fn stream_length_limit_is_oversize() {
        let (client, server) = streamed_response(false).await;
        let mut budget = Budget::new();
        budget.context(
            RecoveryEndpoint::Oracle,
            RecoveryMethod::GetTransaction,
            None,
        );
        assert!(
            budget
                .read(
                    false,
                    client.recovery_transaction(&stellar_xdr::Hash([0; 32]))
                )
                .await
                .is_err()
        );
        server.await.unwrap();
        assert_eq!(
            budget.failure.unwrap().reason,
            RecoveryReason::ResponseTooLarge
        );
        assert_eq!(budget.used.attempt, 1);
    }

    #[tokio::test]
    async fn other_stream_error_is_transport() {
        let (client, server) = streamed_response(true).await;
        let error = client
            .recovery_transaction(&stellar_xdr::Hash([0; 32]))
            .await
            .unwrap_err();
        server.await.unwrap();
        assert_eq!(read_failure(&error), RecoveryReason::Transport);
    }

    #[tokio::test]
    async fn non_history_oversize_is_typed() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_string("x".repeat(11 * 1024 * 1024)),
            )
            .mount(&server)
            .await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let hash = stellar_xdr::Hash([0; 32]);
        let account = stellar_agent_test_support::signed_envelope::account_id_for_seed([1; 32]);
        let report = OperationalReport {
            latest_ledger: 1,
            close_time_unix: NOW / 1000,
            close_lag_seconds: 0,
        };
        let errors = [
            client
                .recovery_identity_for(crate::endpoint_identity::MAINNET_REQUIREMENTS)
                .await
                .unwrap_err(),
            client.recovery_health().await.unwrap_err(),
            client.recovery_transaction(&hash).await.unwrap_err(),
            crate::account::fetch_account_recovery(&client, &account, &report)
                .await
                .unwrap_err(),
        ];
        for error in errors {
            assert_eq!(read_failure(&error), RecoveryReason::ResponseTooLarge);
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 4);
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_reads_one_measured_ledger() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = endpoint(7, NOW / 1000).await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method":"getLedgers"})))
            .respond_with(|request: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let start = u32::try_from(body["params"]["startLedger"].as_u64().unwrap()).unwrap();
                if body["params"]["pagination"]["limit"] == 200 {
                    let mut result = page_json(start, 200, start + 199, NOW / 1000);
                    result["ledgers"][0]["metadataXdr"] = json!("x".repeat(11 * 1024 * 1024));
                    return wiremock::ResponseTemplate::new(200)
                        .insert_header("transfer-encoding", "chunked")
                        .set_body_json(json!({"jsonrpc":"2.0", "id":body["id"], "result":result}));
                }
                let mut result = page_json(start, 1, 7, NOW / 1000);
                result["ledgers"][0]["metadataXdr"] = json!("x".repeat(1_009_496));
                let mut answer = json!({"jsonrpc":"2.0","id":body["id"],"result":result});
                let padding = 1_010_468 - serde_json::to_vec(&answer).unwrap().len() - 13;
                answer["padding"] = json!("x".repeat(padding));
                assert_eq!(serde_json::to_vec(&answer).unwrap().len(), 1_010_468);
                wiremock::ResponseTemplate::new(200).set_body_json(answer)
            })
            .with_priority(1)
            .mount(&server)
            .await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let (evaluations, _, requests, missing) = public_outcomes_fixture(
            &EndpointPair::from_clients(&client, Some(&client)),
            &[serve_absence(&server, 7).await],
            NOW,
        )
        .await
        .unwrap();
        assert!(evaluations[0].attempt.sequence_release.is_some());
        assert!(missing.is_none());
        assert_eq!(
            requests,
            RecoveryRequests {
                attempt: 6,
                shared: 4
            }
        );
        for request in server.received_requests().await.unwrap() {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            if body["method"] == "getLedgers" {
                assert_eq!(
                    body["params"]["pagination"]["limit"], 1,
                    "recovery reads at most one ledger"
                );
            }
        }
        let error = client
            .inner
            .get_ledgers(LedgerStart::Ledger(1), Some(200), None)
            .await
            .unwrap_err();
        assert_eq!(rpc_failure(&error), RecoveryReason::ResponseTooLarge);
        let stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::Transport(error)) =
            error
        else {
            panic!("stream transport error required");
        };
        assert!(
            matches!(error.downcast_ref::<jsonrpsee_http_client::transport::Error>(),
            Some(jsonrpsee_http_client::transport::Error::Http(jsonrpsee_core::http_helpers::HttpError::Stream(error)))
                if crate::retry::stream_is_length_limit(error.as_ref()))
        );
    }

    #[test]
    fn retention_close_times_are_preserved() {
        let observed = observed(
            json!({"status":"NOT_FOUND", "oldestLedger":1, "latestLedger":7,
            "oldestLedgerCloseTime":"10", "latestLedgerCloseTime":20}),
        );
        assert_eq!(observed.oldest_ledger_close_time, Some(json!("10")));
        assert_eq!(observed.latest_ledger_close_time, Some(json!(20)));
        let absent = crate::ObservedTransaction::from_json(&json!({"status":"NOT_FOUND"})).unwrap();
        assert_eq!(absent.oldest_ledger_close_time, None);
        assert_eq!(absent.latest_ledger_close_time, None);
    }

    #[tokio::test]
    async fn rate_limit_is_typed() {
        for status in [429, 503] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(wiremock::ResponseTemplate::new(status))
                .mount(&server)
                .await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let error = client.recovery_health().await.unwrap_err();
            assert_eq!(read_failure(&error), RecoveryReason::RateLimited);
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(|request: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(json!({"jsonrpc":"2.0", "id":body["id"],
                "error":{"code":-32001,"message":"provider secret"}}))
            })
            .mount(&server)
            .await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let mut budget = Budget::new();
        assert!(budget.read(true, client.recovery_health()).await.is_err());
        assert_eq!(budget.failure.unwrap().reason, RecoveryReason::RateLimited);
        assert!(
            !serde_json::to_string(&budget.failure)
                .unwrap()
                .contains("secret")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn all_reads_share_absolute_deadline() {
        for method in [
            RecoveryMethod::GetNetwork,
            RecoveryMethod::GetHealth,
            RecoveryMethod::GetTransaction,
            RecoveryMethod::GetLedgers,
            RecoveryMethod::GetLedgerEntries,
        ] {
            let mut budget = Budget::new();
            budget.context(RecoveryEndpoint::Oracle, method, Some(7));
            let start = Instant::now();
            assert_eq!(
                budget
                    .read::<(), crate::client::RecoveryReadError>(false, std::future::pending())
                    .await,
                Err(ReadFailure::Deadline)
            );
            assert_eq!(Instant::now() - start, Duration::from_secs(20));
            let failure = budget.failure.unwrap();
            assert_eq!(
                failure,
                RecoveryFailure {
                    reason: RecoveryReason::Deadline,
                    endpoint: RecoveryEndpoint::Oracle,
                    method,
                    ledger: Some(7)
                }
            );
            assert_eq!(
                budget
                    .read(false, async {
                        Ok::<_, crate::client::RecoveryReadError>(())
                    })
                    .await,
                Err(ReadFailure::Deadline)
            );
            assert_eq!(budget.used.attempt, 1);
            let report = RecoveryReport {
                requests: budget.used,
                evaluated: 0,
                missing: Some(failure),
                attempts: Vec::new(),
                refusal: None,
                subject: None,
            };
            assert!(
                matches!(report.require_evidence(), Err(RecoveryError::NeedsEvidence(seen)) if seen == failure)
            );
        }
    }

    /// The release proof of `id`'s first attempt, as the window holds it.
    #[cfg(feature = "mainnet-write")]
    fn proof_of(fx: &Fx, id: OperationId) -> Option<serde_json::Value> {
        fx.record(id).attempts[0]
            .sequence_released
            .as_ref()
            .map(|proof| serde_json::to_value(proof).unwrap())
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_released_attempts_free_their_slots() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // Non-runnable released attempts are filtered before the four oldest;
        // due matched-release attempts are selected and decided first.
        for filtered in [true, false] {
            let mut fx = Fx::new();
            let mut ids = Vec::new();
            for n in 1..=5 {
                fx.clock.set(NOW + u64::from(n));
                ids.push(unknown_with(&mut fx, n, NOW / 1_000 - 10, vec![]).id());
            }
            fx.clock.set(NOW);
            let account = stellar_agent_test_support::signed_envelope::account_id_for_seed([1; 32]);
            fx.rewrite(|wire| {
                for auth in &mut wire.authorizations {
                    let super::super::DomainBinding::Transaction { source, .. } = &mut auth.binding
                    else {
                        panic!("classic binding required");
                    };
                    *source = account.clone();
                }
            });
            for id in &ids[..4] {
                fx.recorder()
                    .record_evidence(
                        *id,
                        1,
                        &EvidenceInput {
                            sequence_released: Some(SequenceReleaseInput {
                                primary_ledger: 7,
                                witness_ledger: 7,
                                min_close_time_ms: NOW,
                            }),
                            ..EvidenceInput::default()
                        },
                    )
                    .unwrap();
            }
            if filtered {
                let snapshot = OperationStatus::new(&fx.store, &fx.profile)
                    .outcome_snapshot(None)
                    .unwrap();
                let runs: Vec<_> = snapshot
                    .iter()
                    .map(|attempt| {
                        json!({"version":1,
                            "exposure":recovery_exposure_digest(
                                attempt.operation_id, 1, &attempt.exposure).unwrap(),
                            "phase":"stopped", "run_started_ms":NOW - 1_000,
                            "run_deadline_ms":NOW + 19_000, "automatic_runs":16,
                            "consecutive_stops":16,
                            "stop":{"reason":"missing_field","stage":"hash",
                                "method":"get_transaction","roles":["primary"],"ledger":null,
                                "target":null,"stopped_at_ms":NOW - 1_000,"class":"automatic",
                                "earliest_retry_ms":NOW + 3_599_000}})
                    })
                    .collect();
                fx.rewrite(|wire| {
                    for (record, run) in wire.operations.as_mut().unwrap().records[..4]
                        .iter_mut()
                        .zip(&runs)
                    {
                        record.attempts[0].recovery_run =
                            Some(serde_json::from_value(run.clone()).unwrap());
                    }
                });
            }
            let held: Vec<_> = ids[..4]
                .iter()
                .map(|id| serde_json::to_value(fx.record(*id)).unwrap())
                .collect();
            let fifth = serde_json::to_value(fx.record(ids[4])).unwrap();
            let primary = endpoint(7, NOW / 1_000).await;
            let oracle = endpoint(8, NOW / 1_000).await;
            serve_absence(&primary, 7).await;
            serve_absence(&oracle, 8).await;
            let primary_client = StellarRpcClient::new(&primary.uri()).unwrap();
            let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
            let (writer, _) = crate::checked::fixtures::keyed_writer(&fx.profile.audit_log_path);
            let pass = || {
                recover_sequences(
                    &fx.store,
                    &fx.profile,
                    EndpointPair::from_clients(&primary_client, Some(&oracle_client)),
                    &writer,
                    None,
                )
            };
            if filtered {
                assert_eq!(pass().await.unwrap().evaluated, 1);
                for (id, before) in ids[..4].iter().zip(&held) {
                    assert_eq!(&serde_json::to_value(fx.record(*id)).unwrap(), before);
                }
            } else {
                let report = pass().await.unwrap();
                assert_eq!(report.evaluated, 4);
                // Fresh hashes and accounts decide each matched release
                // without another ledger read.
                assert_eq!(
                    report.requests,
                    RecoveryRequests {
                        shared: 4,
                        attempt: 16
                    }
                );
                for server in [&primary, &oracle] {
                    assert_eq!(rpc_request_count(server, "getLedgers").await, 0);
                }
                for id in &ids[..4] {
                    assert_eq!(fx.record(*id).state, OperationState::NotIncluded);
                }
                assert_eq!(serde_json::to_value(fx.record(ids[4])).unwrap(), fifth);
                assert_eq!(pass().await.unwrap().evaluated, 1);
            }
            let proof = proof_of(&fx, ids[4]).expect("the fifth attempt releases");
            assert_eq!(proof["primary_ledger"], 7);
            assert_eq!(proof["witness_ledger"], 7);
        }
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_endpoint_identity_refusal_refuses_the_pass() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let id = unknown_with(&mut fx, 1, NOW / 1_000 - 10, vec![]).id();
        let (writer, _) = crate::checked::fixtures::keyed_writer(&fx.profile.audit_log_path);
        for refuse_primary in [true, false] {
            for identity in [
                json!({"passphrase":"wrong", "protocolVersion":23}),
                json!({"passphrase":stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE, "protocolVersion":1}),
            ] {
                let primary = endpoint(7, NOW / 1_000).await;
                let oracle = endpoint(8, NOW / 1_000).await;
                Mock::given(method("POST"))
                    .and(body_partial_json(json!({"method":"getNetwork"})))
                    .respond_with(EchoIdResponder::new(identity))
                    .with_priority(1)
                    .mount(if refuse_primary { &primary } else { &oracle })
                    .await;
                let primary_client = StellarRpcClient::new(&primary.uri()).unwrap();
                let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
                let before = std::fs::read(fx.store.path()).unwrap();
                let error = recover_sequences(
                    &fx.store,
                    &fx.profile,
                    EndpointPair::from_clients(&primary_client, Some(&oracle_client)),
                    &writer,
                    None,
                )
                .await
                .unwrap_err();
                assert!(
                    matches!(&error, RecoveryError::Context { source, .. } if matches!(source.as_ref(), RecoveryError::EndpointIdentity(_))),
                    "{error:?}"
                );
                assert_eq!(std::fs::read(fx.store.path()).unwrap(), before);
                assert!(fx.record(id).attempts[0].recovery.is_none());
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_oracle_behind_the_primary_keeps_its_bound() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let primary = endpoint(8, NOW / 1_000).await;
        let oracle = endpoint(7, NOW / 1_000).await;
        let primary_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let report = OperationalReport {
            latest_ledger: 8,
            close_time_unix: NOW / 1_000,
            close_lag_seconds: 0,
        };
        let observation = submission_observation(
            Some(&oracle_client),
            &report,
            Instant::now() + Duration::from_secs(2),
        )
        .await;
        assert_eq!(observation.pre_exposure_ledger, Some(7));
        assert_eq!(requested_starts(&oracle).await, [7]);
        let mut attempt = serve_absence(&primary, 8).await;
        serve_absence(&oracle, 7).await;
        attempt.pre_exposure_ledger = observation.pre_exposure_ledger;
        let (evaluations, _, _, _) = public_outcomes_fixture(
            &EndpointPair::from_clients(&primary_client, Some(&oracle_client)),
            &[attempt],
            NOW,
        )
        .await
        .unwrap();
        let committed = &evaluations[0].attempt;
        assert!(!committed.recovery.history_incomplete);
        assert!(committed.sequence_release.is_some());
    }

    /// Binds the first authorization of `fx` to the seed-1 G account.
    fn bind_source(fx: &mut Fx) {
        let account = stellar_agent_test_support::signed_envelope::account_id_for_seed([1; 32]);
        fx.rewrite(|wire| {
            let super::super::DomainBinding::Transaction { source, .. } =
                &mut wire.authorizations[0].binding
            else {
                panic!("classic binding required");
            };
            *source = account.clone();
        });
    }

    /// Serves `server`'s `NOT_FOUND` answer and source account at `tip`, and
    /// returns a due timed attempt template with that authenticated source.
    async fn serve_absence(server: &MockServer, tip: u32) -> RecoveryAttempt {
        let account = stellar_agent_test_support::signed_envelope::account_id_for_seed([1; 32]);
        mount(
            server,
            "getTransaction",
            json!({"status":"NOT_FOUND", "oldestLedger":1, "latestLedger":tip,
                "oldestLedgerCloseTime":1, "latestLedgerCloseTime":NOW/1000}),
        )
        .await;
        let mut entries =
            stellar_agent_test_support::signed_envelope::ledger_entries_result_for(&[&account]);
        entries["latestLedger"] = json!(tip);
        mount(server, "getLedgerEntries", entries).await;
        // Due at (max_time + 6) * 1000 = NOW - 4000.
        let mut template = attempt(NOW / 1_000 - 10);
        template.account = Some(account);
        template
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_release_admits_a_second_envelope_through_the_recorder() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::SubmissionRecorder;
        use crate::checked::fixtures;
        let (fx, attempt, first) = exposed_fixture("recovery-reuse").await;
        let later = NOW + 200_000;
        fx.clock.set(later);
        // Another envelope at the first envelope's source and sequence.
        let envelope = |offset: u64, signed: bool| {
            let builder = stellar_agent_test_support::signed_envelope::SignedTestEnvelope::builder(
                fixtures::SIGNER_SEED,
            )
            .network_passphrase(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
            .time_bounds(0, later / 1_000 + 120 + offset)
            .sequence(fixtures::SEQUENCE);
            if signed {
                builder.build()
            } else {
                builder.unsigned().build()
            }
        };
        let unreleased_unsigned = envelope(1, false);
        let unreleased = fixtures::intent(&envelope(1, true));
        assert_eq!(
            (unreleased.source.as_str(), unreleased.sequence),
            (first.source.as_str(), first.sequence)
        );
        let refused = fx
            .try_mint(
                fixtures::tx_binding(
                    unreleased_unsigned.envelope_xdr(),
                    unreleased_unsigned.tx_hash_hex(),
                ),
                &[],
                None,
                "approval-unreleased",
            )
            .unwrap_err();
        assert!(
            matches!(
                refused,
                crate::policy_state::WindowStoreError::DuplicateSequence { tx_hash }
                    if stellar_agent_core::hex::encode(&tx_hash) == first.tx_hash
            ),
            "{refused:?}"
        );
        assert!(
            fx.receipts
                .get(&unreleased.envelope_hash)
                .unwrap()
                .is_none()
        );
        let submit = |offset: u64, nonce: &'static str| {
            let unsigned = envelope(offset, false);
            let intent = fixtures::intent(&envelope(offset, true));
            assert_eq!(
                (intent.source.as_str(), intent.sequence),
                (first.source.as_str(), first.sequence)
            );
            let grant = fx.mint(
                fixtures::tx_binding(unsigned.envelope_xdr(), unsigned.tx_hash_hex()),
                &[],
                None,
                nonce,
            );
            let recorder = fx.recorder(vec![], Some(Arc::clone(&fx.writer)));
            async move {
                let result = recorder
                    .pre_send_authorized(&intent, crate::MainnetSubmitGrant::Tx(grant).into())
                    .await;
                (intent, result)
            }
        };
        let primary = endpoint(9, later / 1_000).await;
        let oracle = endpoint(10, later / 1_000).await;
        serve_absence(&primary, 9).await;
        serve_absence(&oracle, 10).await;
        let primary_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        recover_sequences(
            &fx.window,
            &fx.profile,
            EndpointPair::from_clients(&primary_client, Some(&oracle_client)),
            &fx.writer,
            None,
        )
        .await
        .unwrap();
        assert!(fx.operation_record(attempt)["attempts"][0]["sequence_released"].is_object());
        let (released, admitted) = submit(2, "approval-released").await;
        assert!(
            !format!("{admitted:?}").contains(&first.tx_hash),
            "{admitted:?}"
        );
        assert!(fx.receipts.get(&released.envelope_hash).unwrap().is_some());
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_status_keeps_its_answer_when_recovery_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let id = unknown_with(&mut fx, 1, NOW / 1_000 - 10, vec![]).id();
        let snapshot = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(None)
            .unwrap();
        let ExposureIdentity::Classic {
            tx_hash,
            envelope_sha256,
            sequence,
            max_time,
            ..
        } = snapshot[0].exposure.clone()
        else {
            panic!("classic attempt required")
        };
        let primary = endpoint(7, NOW / 1_000).await;
        let oracle = endpoint(8, NOW / 1_000).await;
        for server in [&primary, &oracle] {
            mount(server, "getTransaction", json!({"status":"NOT_FOUND","latestLedger":7,"oldestLedger":1,"latestLedgerCloseTime":(NOW/1000).to_string(),"oldestLedgerCloseTime":"1"})).await;
        }
        Mock::given(method("POST"))
            .and(body_partial_json(
                json!({"method":"getLedgers", "params":{"pagination":{"limit":1}}}),
            ))
            .respond_with(move |request: &wiremock::Request| {
                ledgers_responder(7, NOW / 1_000)(request).set_delay(Duration::from_millis(800))
            })
            .with_priority(1)
            .mount(&primary)
            .await;
        let primary_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let (writer, _) = crate::checked::fixtures::keyed_writer(&fx.profile.audit_log_path);
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        // The requested transaction has a pending receipt.
        let receipts = crate::submission_flow::open_receipts("ops").unwrap();
        receipts
            .try_begin(
                &stellar_agent_core::hex::encode(&envelope_sha256),
                &stellar_agent_core::hex::encode(&tx_hash),
                &crate::checked::fixtures::account([1; 32]),
                sequence,
                max_time,
                1,
            )
            .unwrap();
        receipts
            .mark_submitted(&stellar_agent_core::hex::encode(&envelope_sha256))
            .unwrap();
        let tx_hash = stellar_agent_core::hex::encode(&tx_hash);
        let lookup = || {
            crate::submission_flow::transaction_status(
                crate::submission_flow::StatusRequest {
                    profile: &fx.profile,
                    profile_name: "ops",
                    tx_hash: &tx_hash,
                    window: &fx.store,
                    client: &primary_client,
                    oracle: Some(&oracle_client),
                    retry_recovery: false,
                    surface: RecoverySurface::CliStatus,
                },
                || Ok(home.path().join("approvals")),
                || Ok(Arc::clone(&writer)),
            )
        };
        // The control lookup runs without the recovery stage.
        crate::submission_flow::STATUS_RECOVERY_DISABLED.set(true);
        let control = lookup().await.unwrap();
        crate::submission_flow::STATUS_RECOVERY_DISABLED.set(false);
        assert!(control.record.is_some(), "{control:?}");
        assert_eq!(fx.record(id).attempts[0].recovery, None);
        // An owed accounting expiry, so the drain has a row to deliver.
        let decision_id = owe_one_accounting_expiry(&fx);
        let audit_log = || std::fs::read_to_string(&fx.profile.audit_log_path).unwrap_or_default();
        assert!(!audit_log().contains(decision_id.as_str()));
        let mut sink = Sink::default();
        let (refused, ()) = tokio::join!(lookup(), async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            OperationRecorder::new(&fx.store, &fx.profile, &mut sink, "concurrent")
                .record_evidence(
                    id,
                    1,
                    &EvidenceInput {
                        recovery: Some(RecoveryUpdate {
                            disagreements: 3,
                            ..RecoveryUpdate::default()
                        }),
                        ..EvidenceInput::default()
                    },
                )
                .unwrap();
        });
        let refused = refused.unwrap();
        // The stale snapshot commits nothing: the concurrent update stands.
        let recovery = fx.record(id).attempts[0].recovery.clone().unwrap();
        assert_eq!(recovery.disagreements, 3);
        assert_eq!(recovery.last_pass_at_ms, None);
        // Receipt and reservation values match the control; managed evidence stays unknown.
        assert_eq!(refused.chain_status, "UNKNOWN");
        assert_eq!(refused.ledger, None);
        assert_eq!(
            refused.recovery.refusal.as_ref().map(|r| r.code),
            Some("submission.record_unavailable")
        );
        assert_eq!(refused.record, control.record);
        assert_eq!(refused.reservation, control.reservation);
        assert_eq!(refused.reservation_open, control.reservation_open);
        // The drain delivered the owed row through the writer.
        assert!(audit_log().contains(decision_id.as_str()));
        assert!(
            fx.store
                .owed_accounting_expiries(&fx.profile)
                .unwrap()
                .unacknowledged
                .is_empty()
        );
    }

    /// The retry fixture refuses a receipt claim that records no new
    /// receipt: a second call on a fresh window store meets, in the shared
    /// receipt store, the receipt of the first call's attempt.
    #[cfg(all(feature = "mainnet-write", feature = "test-helpers"))]
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn retry_fixture_refuses_a_claim_that_records_no_receipt() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::TempDir::new().unwrap();
        let receipts =
            stellar_agent_core::profile::receipt::ReceiptStore::open_at(dir.path(), "retry")
                .unwrap();
        let fx = Fx::new();
        canonical_retry_fixture(&fx.store, &fx.profile, &receipts, "retry-1", "nonce-1").unwrap();
        drop(fx);
        let fx = Fx::new();
        let error =
            canonical_retry_fixture(&fx.store, &fx.profile, &receipts, "retry-2", "nonce-2")
                .unwrap_err();
        assert!(
            matches!(&error, WindowStoreError::Invalid { detail }
                if detail.contains("recorded no new receipt")),
            "{error:?}"
        );
    }

    struct GatedOracleResponder {
        result: serde_json::Value,
        arrived: std::sync::Arc<std::sync::atomic::AtomicBool>,
        release: std::sync::Arc<std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
    }

    impl wiremock::Respond for GatedOracleResponder {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            self.arrived
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let rx = self.release.lock().unwrap().take();
            if let Some(rx) = rx {
                let _ = rx.recv();
            }
            wiremock::ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": self.result,
            }))
        }
    }

    /// An expired deadline or either oracle read completing at the deadline
    /// leaves the oracle bound absent. The valid fixture completing one
    /// millisecond earlier retains the bound.
    #[tokio::test(start_paused = true)]
    async fn submission_observation_oracle_at_deadline_omits_bound() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex, mpsc};
        use stellar_agent_test_support::timing::{ClockHold, let_io_run, wait_until};

        let latest_json = json!({
            "id": "hash-150",
            "protocolVersion": 21,
            "sequence": 150,
        });
        let ledgers_json = json!({
            "latestLedger": 150,
            "latestLedgerCloseTime": "1800000000",
            "oldestLedger": 1,
            "oldestLedgerCloseTime": 1,
            "cursor": "150",
            "ledgers": [],
        });

        // 1. Already-expired deadline sends zero requests to the oracle.
        {
            let _hold = ClockHold::new();
            let srv = MockServer::start().await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getLatestLedger"})))
                .respond_with(EchoIdResponder::new(latest_json.clone()))
                .mount(&srv)
                .await;
            let client = StellarRpcClient::new(&srv.uri()).unwrap();
            assert_eq!(oracle_latest_ledger(&client, Instant::now()).await, None);
            assert_eq!(rpc_request_count(&srv, "getLatestLedger").await, 0);
        }

        // 2. Gate either `getLatestLedger` or `getLedgers` and release at
        //    exact deadline vs 1 ms before deadline.
        let span = Duration::from_millis(500);
        for (label, gate_latest, at_deadline) in [
            ("getLatestLedger exact deadline", true, true),
            ("getLatestLedger control", true, false),
            ("getLedgers exact deadline", false, true),
            ("getLedgers control", false, false),
        ] {
            let _hold = ClockHold::new();
            let arrived = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::channel();
            let srv = MockServer::start().await;
            if gate_latest {
                Mock::given(method("POST"))
                    .and(body_partial_json(json!({"method": "getLatestLedger"})))
                    .respond_with(GatedOracleResponder {
                        result: latest_json.clone(),
                        arrived: Arc::clone(&arrived),
                        release: Arc::new(Mutex::new(Some(rx))),
                    })
                    .mount(&srv)
                    .await;
                Mock::given(method("POST"))
                    .and(body_partial_json(json!({"method": "getLedgers"})))
                    .respond_with(EchoIdResponder::new(ledgers_json.clone()))
                    .mount(&srv)
                    .await;
            } else {
                Mock::given(method("POST"))
                    .and(body_partial_json(json!({"method": "getLatestLedger"})))
                    .respond_with(EchoIdResponder::new(latest_json.clone()))
                    .mount(&srv)
                    .await;
                Mock::given(method("POST"))
                    .and(body_partial_json(json!({"method": "getLedgers"})))
                    .respond_with(GatedOracleResponder {
                        result: ledgers_json.clone(),
                        arrived: Arc::clone(&arrived),
                        release: Arc::new(Mutex::new(Some(rx))),
                    })
                    .mount(&srv)
                    .await;
            }
            let client = StellarRpcClient::new(&srv.uri()).unwrap();
            let report = crate::operational::OperationalReport {
                latest_ledger: 200,
                close_time_unix: 1_800_000_000,
                close_lag_seconds: 1,
            };
            let start = Instant::now();
            let deadline = start + span;
            let mut obs = std::pin::pin!(submission_observation(Some(&client), &report, deadline));

            tokio::select! {
                biased;
                res = &mut obs => panic!("{label}: completed before release: {res:?}"),
                () = wait_until(label, || arrived.load(Ordering::SeqCst)) => {}
            }
            assert_eq!(Instant::now(), start, "{label}");
            tx.send(()).unwrap();
            let_io_run(Duration::from_millis(50)).await;
            assert_eq!(Instant::now(), start, "{label}");

            let step = if at_deadline {
                span
            } else {
                span - Duration::from_millis(1)
            };
            tokio::time::advance(step).await;
            let observed = obs.await;
            assert_eq!(
                observed.observation.as_ref().map(|o| o.ledger),
                Some(200),
                "{label}"
            );
            if at_deadline {
                assert_eq!(observed.pre_exposure_ledger, None, "{label}");
                if gate_latest {
                    assert_eq!(rpc_request_count(&srv, "getLedgers").await, 0, "{label}");
                } else {
                    assert_eq!(rpc_request_count(&srv, "getLedgers").await, 1, "{label}");
                }
            } else {
                assert_eq!(observed.pre_exposure_ledger, Some(150), "{label}");
                assert_eq!(rpc_request_count(&srv, "getLedgers").await, 1, "{label}");
            }
        }
    }

    /// A `getTransaction` answer that includes `envelope_xdr` in `ledger`.
    pub(super) fn ok_tx_json(
        tx_hash: &[u8; 32],
        envelope_xdr: &str,
        result_xdr: &str,
        ledger: u32,
        close: u64,
        success: bool,
    ) -> serde_json::Value {
        json!({
            "status": if success { "SUCCESS" } else { "FAILED" },
            "ledger": ledger,
            "createdAt": close.to_string(),
            "txHash": stellar_agent_core::hex::encode(tx_hash),
            "envelopeXdr": envelope_xdr,
            "resultXdr": result_xdr,
            "latestLedger": ledger + 2,
            "oldestLedger": 1,
        })
    }

    pub(super) fn build_classic_pair(
        source_seed: [u8; 32],
        sequence: i64,
        max_time: u64,
        fee: u32,
    ) -> (String, String, [u8; 32], [u8; 32], [u8; 32], String) {
        use sha2::{Digest as _, Sha256};
        use stellar_xdr::{
            DecoratedSignature, Limits, Memo, MuxedAccount, Operation, OperationBody, PaymentOp,
            Preconditions, SequenceNumber, Signature, SignatureHint, TimeBounds, TimePoint,
            Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256,
            WriteXdr as _,
        };
        let source_pk = Uint256(
            ed25519_dalek::SigningKey::from_bytes(&source_seed)
                .verifying_key()
                .to_bytes(),
        );
        let source = stellar_strkey::ed25519::PublicKey(source_pk.0)
            .to_string()
            .to_string();
        let dest_pk = Uint256([0x22; 32]);
        let tx = Transaction {
            source_account: MuxedAccount::Ed25519(source_pk.clone()),
            fee,
            seq_num: SequenceNumber(sequence),
            cond: if max_time > 0 {
                Preconditions::Time(TimeBounds {
                    min_time: TimePoint(0),
                    max_time: TimePoint(max_time),
                })
            } else {
                Preconditions::None
            },
            memo: Memo::None,
            operations: vec![Operation {
                source_account: None,
                body: OperationBody::Payment(PaymentOp {
                    destination: MuxedAccount::Ed25519(dest_pk),
                    asset: stellar_xdr::Asset::Native,
                    amount: 10_000_000,
                }),
            }]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        };
        let unsigned_env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: tx.clone(),
            signatures: Default::default(),
        });
        let unsigned_xdr = unsigned_env.to_xdr_base64(Limits::none()).unwrap();
        let unsigned_sha = crate::operation_entry::unsigned_envelope_sha256(&unsigned_xdr);
        let tx_hash_hex = crate::submit::compute_local_tx_hash_hex(
            &unsigned_env,
            stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
        )
        .unwrap();
        let tx_hash = stellar_agent_core::hex::decode_hex32(&tx_hash_hex).unwrap();
        let signed_env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: vec![DecoratedSignature {
                hint: SignatureHint([1, 2, 3, 4]),
                signature: Signature(vec![9_u8; 64].try_into().unwrap()),
            }]
            .try_into()
            .unwrap(),
        });
        let signed_xdr = signed_env.to_xdr_base64(Limits::none()).unwrap();
        let signed_sha: [u8; 32] = Sha256::digest(signed_xdr.as_bytes()).into();
        (
            source,
            unsigned_xdr,
            unsigned_sha,
            signed_sha,
            tx_hash,
            signed_xdr,
        )
    }

    struct NoUnsigned;

    impl stellar_agent_core::profile::receipt::SequenceReleases for NoUnsigned {
        fn sequence_released(&self, _: &stellar_agent_core::profile::receipt::AttemptRef) -> bool {
            false
        }
    }

    /// Authenticated claims can recover before a receipt exists. Checked
    /// inclusion settles the claim. Paired post-expiry sequence evidence releases
    /// the pair without an outcome or spending refund. Detached receipt repair
    /// survives reopen and is idempotent.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    #[allow(
        clippy::too_many_lines,
        reason = "claimed-owner recovery exercises all positive and negative cells"
    )]
    async fn checked_pair_admission_survives_restart_and_handoff() {
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::receipt::{
            EnvelopeIdentity, ReceiptStatus, SequenceReleases as _,
        };

        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let max_time_s = NOW / 1_000 + 60;
        let (source, unsigned_xdr, unsigned_sha, signed_sha, tx_hash, signed_xdr) =
            build_classic_pair([0x41; 32], 101, max_time_s, 100);
        let (_, _, _, _, _, wrong_fee_xdr) = build_classic_pair([0x41; 32], 101, max_time_s, 200);
        let (_, _, _, _, _, wrong_source_xdr) =
            build_classic_pair([0x42; 32], 101, max_time_s, 100);
        let (_, _, _, _, _, wrong_seq_xdr) = build_classic_pair([0x41; 32], 102, max_time_s, 100);
        let (_, _, _, _, _, wrong_bound_xdr) =
            build_classic_pair([0x41; 32], 101, max_time_s + 5, 100);

        let make_non_total = || {
            WindowEntry::new(
                StateKey::new("ops", 1, "native", 86_400),
                NOW,
                40,
                WindowLimit::Amount {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000,
                },
            )
        };
        let make_total = || {
            WindowEntry::new(
                StateKey::new("ops", 1, "total:native", 0),
                NOW,
                30,
                WindowLimit::Total {
                    asset: "native".to_owned(),
                    max_stroops: 1_000,
                },
            )
            .with_epoch(Some([7; 32]))
        };

        // 1. Negative checks on expired Claimed no-operation owner: wrong unsigned digest,
        //    wrong source, wrong sequence, wrong max_time, single-primary SUCCESS,
        //    two NOT_FOUNDs with host clock past max_time, and missing legacy max_time.
        for (label, primary_body, oracle_body, legacy_no_bound) in [
            (
                "wrong-unsigned-digest",
                ok_tx_json(
                    &tx_hash,
                    &wrong_fee_xdr,
                    &result_text(true, 100),
                    40,
                    max_time_s - 5,
                    true,
                ),
                ok_tx_json(
                    &tx_hash,
                    &wrong_fee_xdr,
                    &result_text(true, 100),
                    40,
                    max_time_s - 5,
                    true,
                ),
                false,
            ),
            (
                "wrong-source",
                ok_tx_json(
                    &tx_hash,
                    &wrong_source_xdr,
                    &result_text(true, 100),
                    40,
                    max_time_s - 5,
                    true,
                ),
                ok_tx_json(
                    &tx_hash,
                    &wrong_source_xdr,
                    &result_text(true, 100),
                    40,
                    max_time_s - 5,
                    true,
                ),
                false,
            ),
            (
                "wrong-sequence",
                ok_tx_json(
                    &tx_hash,
                    &wrong_seq_xdr,
                    &result_text(true, 100),
                    40,
                    max_time_s - 5,
                    true,
                ),
                ok_tx_json(
                    &tx_hash,
                    &wrong_seq_xdr,
                    &result_text(true, 100),
                    40,
                    max_time_s - 5,
                    true,
                ),
                false,
            ),
            (
                "wrong-max-time",
                ok_tx_json(
                    &tx_hash,
                    &wrong_bound_xdr,
                    &result_text(true, 100),
                    40,
                    max_time_s - 5,
                    true,
                ),
                ok_tx_json(
                    &tx_hash,
                    &wrong_bound_xdr,
                    &result_text(true, 100),
                    40,
                    max_time_s - 5,
                    true,
                ),
                false,
            ),
            (
                "single-primary-success",
                ok_tx_json(
                    &tx_hash,
                    &signed_xdr,
                    &result_text(true, 100),
                    40,
                    max_time_s - 5,
                    true,
                ),
                json!({"status": "NOT_FOUND", "latestLedger": 42, "oldestLedger": 1}),
                false,
            ),
            (
                "two-not-found-host-clock-only",
                json!({"status": "NOT_FOUND", "latestLedger": 42, "oldestLedger": 1, "latestLedgerCloseTime": (max_time_s - 1).to_string(), "oldestLedgerCloseTime": "1"}),
                json!({"status": "NOT_FOUND", "latestLedger": 42, "oldestLedger": 1, "latestLedgerCloseTime": (max_time_s - 1).to_string(), "oldestLedgerCloseTime": "1"}),
                false,
            ),
            (
                "missing-legacy-max-time",
                json!({"status": "NOT_FOUND", "latestLedger": 42, "oldestLedger": 1, "latestLedgerCloseTime": (max_time_s + 20).to_string(), "oldestLedgerCloseTime": "1"}),
                json!({"status": "NOT_FOUND", "latestLedger": 42, "oldestLedger": 1, "latestLedgerCloseTime": (max_time_s + 20).to_string(), "oldestLedgerCloseTime": "1"}),
                true,
            ),
        ] {
            let fx = Fx::new();
            let req = fx.mint_request(
                super::super::ledger::DomainBinding::Transaction {
                    unsigned_envelope_sha256: unsigned_sha,
                    tx_hash,
                    source: source.clone(),
                    sequence: 101,
                    max_time: (!legacy_no_bound).then_some(max_time_s),
                },
                fx.policy(),
                vec![make_non_total()],
            );
            let minted = fx.store.mint_authorization(&fx.profile, &req).unwrap();
            fx.claim(&req, &minted);
            // Advance host clock past authorization expiry and max_time, while ledger close_time controls chain time.
            let ledger_close = if label == "missing-legacy-max-time" {
                max_time_s + 20
            } else {
                max_time_s - 1
            };
            fx.clock.set((max_time_s + 30) * 1_000);
            let primary = endpoint(42, ledger_close).await;
            let oracle = endpoint(42, ledger_close).await;
            mount(&primary, "getTransaction", primary_body).await;
            mount(&oracle, "getTransaction", oracle_body).await;
            let p_client = StellarRpcClient::new(&primary.uri()).unwrap();
            let o_client = StellarRpcClient::new(&oracle.uri()).unwrap();
            let writer =
                crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
            let report = recover_outcomes_committed(
                &fx.store,
                &fx.profile,
                EndpointPair::from_clients(&p_client, Some(&o_client)),
                &writer,
                Some(&tx_hash),
                true,
                RecoverySurface::Dispatch,
                &mut crate::policy_state::CommittedBatch::default(),
            )
            .await
            .unwrap();
            assert_eq!(
                report.subject.as_ref().map(|s| s.chain_status()),
                Some(("UNKNOWN", None)),
                "{label}: must remain UNKNOWN: {report:?}"
            );
            if label == "single-primary-success" {
                assert_eq!(
                    report.subject.as_ref().map(|s| &s.result),
                    Some(&RecoveryResult::NeedsEvidence {
                        reason: RecoveryReason::Disagreement,
                        missing: Some(RecoveryFailure {
                            reason: RecoveryReason::Disagreement,
                            endpoint: RecoveryEndpoint::Primary,
                            method: RecoveryMethod::GetTransaction,
                            ledger: None,
                        }),
                        next_action: RecoveryAction::Wait,
                    }),
                    "{label}: detached subject projection must carry stop failure and wait action"
                );
            }
            assert!(
                !OperationStatus::new(&fx.store, &fx.profile).pair_released(
                    &source,
                    101,
                    EnvelopeIdentity::Unsigned(unsigned_sha),
                ),
                "{label}: negative case must never release pair"
            );
        }

        // 2. Positive paired inclusion for no-operation Claimed owner across
        //    zero holds, non-total-only holds, and mixed total + non-total holds,
        //    both before and after expiry sweep, with crash-safe non-operation projection.
        for (label, holds, sweep_first) in [
            ("zero-holds", vec![], false),
            ("non-total-only-swept", vec![make_non_total()], true),
            (
                "mixed-holds-swept",
                vec![make_non_total(), make_total()],
                true,
            ),
        ] {
            let fx = Fx::new();
            let req = fx.mint_request(
                super::super::ledger::DomainBinding::Transaction {
                    unsigned_envelope_sha256: unsigned_sha,
                    tx_hash,
                    source: source.clone(),
                    sequence: 101,
                    max_time: Some(max_time_s),
                },
                fx.policy(),
                holds.clone(),
            );
            let minted = fx.store.mint_authorization(&fx.profile, &req).unwrap();
            fx.claim(&req, &minted);
            if sweep_first {
                fx.clock.set(minted.expires_at_ms);
            } else {
                // Advance to due time (max_time + 6s) for scheduled detached recovery.
                fx.clock.set((max_time_s + 6) * 1_000);
            }
            let head_close_s = crate::clock::now_ms().unwrap() / 1_000 - 5;
            let primary = endpoint(42, head_close_s).await;
            let oracle = endpoint(42, head_close_s).await;
            let ok_body = ok_tx_json(
                &tx_hash,
                &signed_xdr,
                &result_text(true, 100),
                40,
                max_time_s - 5,
                true,
            );
            mount(&primary, "getTransaction", ok_body.clone()).await;
            mount(&oracle, "getTransaction", ok_body).await;
            let p_client = StellarRpcClient::new(&primary.uri()).unwrap();
            let o_client = StellarRpcClient::new(&oracle.uri()).unwrap();
            let writer =
                crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);

            let report = recover_outcomes_committed(
                &fx.store,
                &fx.profile,
                EndpointPair::from_clients(&p_client, Some(&o_client)),
                &writer,
                Some(&tx_hash),
                true,
                RecoverySurface::Dispatch,
                &mut crate::policy_state::CommittedBatch::default(),
            )
            .await
            .unwrap();
            assert_eq!(
                report.subject.as_ref().map(|s| s.chain_status()),
                Some(("SUCCESS", Some(40))),
                "{label}: {report:?}"
            );
            assert!(
                fx.store
                    .read_for_inspection(&fx.profile)
                    .unwrap()
                    .unwrap()
                    .operations
                    .is_none(),
                "{label}: must not fabricate an operation record"
            );
            assert!(
                OperationStatus::new(&fx.store, &fx.profile).pair_released(
                    &source,
                    101,
                    EnvelopeIdentity::Unsigned(unsigned_sha),
                ),
                "{label}: pair must be released"
            );
            // Every hold settled cleanly without stranded active holds.
            assert!(
                fx.store
                    .read_for_inspection(&fx.profile)
                    .unwrap()
                    .unwrap()
                    .holds
                    .is_empty(),
                "{label}: no stranded holds"
            );

            let hash = stellar_agent_core::hex::encode(&tx_hash);
            let servers = [primary, oracle];
            let locked_status = || {
                crate::submission_flow::tests::selection_status(
                    &fx, "ops", &hash, &servers, false, false, None,
                )
            };
            let pending = locked_status().await;
            assert_eq!(pending.chain_status, "SUCCESS", "{label}");
            assert!(
                pending
                    .recovery
                    .refusal
                    .unwrap()
                    .message
                    .unwrap()
                    .contains("audit.writer_locked"),
                "{label}"
            );

            // Crash-safe non-operation projection & acknowledgement after reopen.
            let receipts = stellar_agent_core::profile::receipt::ReceiptStore::open_at(
                fx.store.path().parent().unwrap(),
                "ops",
            )
            .unwrap();
            let reopened = PersistedWindowStore::at_path(fx.store.path().to_path_buf());
            assert_eq!(
                OperationStatus::new(&reopened, &fx.profile)
                    .detached_projections(Some(&tx_hash))
                    .unwrap()
                    .len(),
                1,
                "{label}: detached projection must be owed before repair"
            );
            crate::submission_flow::recovery::repair_committed_receipts(
                &reopened,
                &fx.profile,
                &receipts,
                &writer,
                Some(&tx_hash),
            )
            .unwrap();
            let projected = receipts
                .get(&stellar_agent_core::hex::encode(&signed_sha))
                .unwrap()
                .expect("projected receipt must exist");
            assert_eq!(projected.status, ReceiptStatus::Success, "{label}");
            assert_eq!(projected.ledger, Some(40), "{label}");
            let after_repair = reopened.read_for_inspection(&fx.profile).unwrap().unwrap();
            assert!(
                after_repair.detached_recovery[0]
                    .decision
                    .as_ref()
                    .unwrap()
                    .checked
                    .projected,
                "{label}: projection must be acknowledged once"
            );
            let settled = locked_status().await;
            assert_eq!(settled.chain_status, "SUCCESS", "{label}");
            assert!(settled.recovery.refusal.is_none(), "{label}: {settled:?}");
            let gen_after_ack = after_repair.generation;
            // Repeating repair after reopen is idempotent (no new window generation).
            crate::submission_flow::recovery::repair_committed_receipts(
                &reopened,
                &fx.profile,
                &receipts,
                &writer,
                Some(&tx_hash),
            )
            .unwrap();
            assert_eq!(
                reopened
                    .read_for_inspection(&fx.profile)
                    .unwrap()
                    .unwrap()
                    .generation,
                gen_after_ack,
                "{label}: repeated repair must be idempotent"
            );
        }

        // 3. Separate fixture: paired post-expiry sequence evidence on no-operation Claimed owner
        //    releases the pair without inventing an outcome or refunding spending.
        {
            let fx = Fx::new();
            let req = fx.mint_request(
                super::super::ledger::DomainBinding::Transaction {
                    unsigned_envelope_sha256: unsigned_sha,
                    tx_hash,
                    source: source.clone(),
                    sequence: 101,
                    max_time: Some(max_time_s),
                },
                fx.policy(),
                vec![make_non_total()],
            );
            let minted = fx.store.mint_authorization(&fx.profile, &req).unwrap();
            fx.claim(&req, &minted);
            let after_expiry = max_time_s + 20;
            fx.clock.set(after_expiry * 1_000);
            let primary = endpoint(50, after_expiry).await;
            let oracle = endpoint(50, after_expiry).await;
            let nf = json!({"status": "NOT_FOUND", "latestLedger": 50, "oldestLedger": 1, "latestLedgerCloseTime": after_expiry.to_string(), "oldestLedgerCloseTime": "1"});
            mount(&primary, "getTransaction", nf.clone()).await;
            mount(&oracle, "getTransaction", nf).await;
            let p_client = StellarRpcClient::new(&primary.uri()).unwrap();
            let o_client = StellarRpcClient::new(&oracle.uri()).unwrap();
            let writer =
                crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
            let report = recover_outcomes_committed(
                &fx.store,
                &fx.profile,
                EndpointPair::from_clients(&p_client, Some(&o_client)),
                &writer,
                Some(&tx_hash),
                true,
                RecoverySurface::Dispatch,
                &mut crate::policy_state::CommittedBatch::default(),
            )
            .await
            .unwrap();
            let subj = report.subject.expect("detached subject result");
            assert!(
                subj.sequence_released,
                "paired post-expiry evidence must release sequence"
            );
            assert_eq!(subj.chain_status(), ("UNKNOWN", None));
            assert!(OperationStatus::new(&fx.store, &fx.profile).pair_released(
                &source,
                101,
                EnvelopeIdentity::Unsigned(unsigned_sha),
            ));
            // Spending stays held (still in active holds or swept entries)!
            let wire = fx.store.read_for_inspection(&fx.profile).unwrap().unwrap();
            let held_amount: i128 = wire
                .holds
                .iter()
                .filter(|h| h.authorization_id == minted.id)
                .map(|h| h.amount)
                .chain(
                    wire.entries
                        .iter()
                        .flat_map(|b| &b.records)
                        .filter(|r| r.authorization_id == Some(minted.id))
                        .map(|r| r.amount),
                )
                .sum();
            assert_eq!(
                held_amount, 40,
                "sequence-only release must keep spending held"
            );
        }

        // 4. Sending operation post-sign/pre-receipt Claimed owner:
        //    (a) paired inclusion steps Sending -> SentOutcomeUnknown -> Succeeded with agreed ledger;
        //    (b) paired sequence-only keeps Sending with no outcome ledger while freeing pair.
        for inclusion in [true, false] {
            let mut fx = Fx::new();
            let handle = fx.open_new(&super::super::operations::OpenRequest {
                business_id: Some(
                    super::super::operations::BusinessId::parse(if inclusion {
                        "sending-claim-inclusion"
                    } else {
                        "sending-claim-sequence"
                    })
                    .unwrap(),
                ),
                tool: super::super::operations::OperationTool::CliPay,
                kind: super::super::operations::OperationKind::Pay,
                intent: super::super::operations::IntentSlot::Envelope {
                    unsigned_envelope_sha256: unsigned_sha,
                    intent_digest: unsigned_sha,
                    max_time: max_time_s,
                },
                envelope_xdr: Some(unsigned_xdr.clone()),
                prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
                rule_ttl_ms: None,
            });
            let req = fx.operation_mint_request(
                &handle,
                super::super::ledger::DomainBinding::Transaction {
                    unsigned_envelope_sha256: unsigned_sha,
                    tx_hash,
                    source: source.clone(),
                    sequence: 101,
                    max_time: Some(max_time_s),
                },
                fx.policy(),
                vec![make_non_total()],
            );
            let started = fx
                .recorder()
                .begin_attempt(
                    &handle,
                    &super::super::operations::AttemptRequest {
                        envelope: Some(super::super::operations::AttemptEnvelope {
                            xdr: unsigned_xdr.clone(),
                            unsigned_envelope_sha256: unsigned_sha,
                        }),
                        authorization: super::super::operations::AttemptAuthorization::Mint(
                            Box::new(req.clone()),
                        ),
                        send_by_ms: max_time_s * 1_000,
                    },
                )
                .unwrap();
            let minted = started.minted.unwrap();
            fx.claim(&req, &minted);
            assert_eq!(fx.record(handle.id()).state, OperationState::Sending);

            let close = if inclusion {
                max_time_s - 5
            } else {
                max_time_s + 20
            };
            fx.clock.set(if inclusion {
                (max_time_s + 6) * 1_000
            } else {
                close * 1_000
            });
            let primary = endpoint(55, close).await;
            let oracle = endpoint(55, close).await;
            let body = if inclusion {
                ok_tx_json(
                    &tx_hash,
                    &signed_xdr,
                    &result_text(true, 100),
                    52,
                    close,
                    true,
                )
            } else {
                json!({"status": "NOT_FOUND", "latestLedger": 55, "oldestLedger": 1, "latestLedgerCloseTime": close.to_string(), "oldestLedgerCloseTime": "1"})
            };
            mount(&primary, "getTransaction", body.clone()).await;
            mount(&oracle, "getTransaction", body).await;
            let p_client = StellarRpcClient::new(&primary.uri()).unwrap();
            let o_client = StellarRpcClient::new(&oracle.uri()).unwrap();
            let writer =
                crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
            let _report = recover_outcomes_committed(
                &fx.store,
                &fx.profile,
                EndpointPair::from_clients(&p_client, Some(&o_client)),
                &writer,
                Some(&tx_hash),
                true,
                RecoverySurface::Dispatch,
                &mut crate::policy_state::CommittedBatch::default(),
            )
            .await
            .unwrap();
            let rec = fx.record(handle.id());
            if inclusion {
                assert_eq!(rec.state, OperationState::Succeeded);
                assert_eq!(rec.result.as_ref().and_then(|r| r.ledger), Some(52));
                // Verify legal intermediate edge Sending -> SentOutcomeUnknown -> Succeeded.
                assert!(
                    rec.history
                        .iter()
                        .any(|step| step.to == OperationState::SentOutcomeUnknown),
                    "Sending must step through SentOutcomeUnknown before final: {:?}",
                    rec.history
                );
            } else {
                assert_eq!(rec.state, OperationState::Sending);
                assert_eq!(rec.result.as_ref().and_then(|r| r.ledger), None);
                assert!(OperationStatus::new(&fx.store, &fx.profile).pair_released(
                    &source,
                    101,
                    EnvelopeIdentity::Unsigned(unsigned_sha),
                ));
            }
        }
    }

    /// Under `PairExclusionPolicy::Checked`, orphan receipts block pair admission
    /// until checked inclusion or paired post-expiry sequence-release evidence. Missing or mismatched provenance
    /// leaves the outcome unknown. A `LegacySigned` release does not match an
    /// unsigned-bearing record.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    #[allow(
        clippy::too_many_lines,
        reason = "exercises Unsigned, LegacySigned, negatives and zero-attempt primary SUCCESS"
    )]
    async fn legacy_orphan_receipt_checked_recovery_releases_pair() {
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::receipt::{
            AttemptRef, BeginSubmissionOutcome, EnvelopeIdentity, PairExclusionPolicy,
            ReceiptStatus, ReceiptStore, SequenceReleases,
        };
        struct OptUnsigned(Option<[u8; 32]>);
        impl SequenceReleases for OptUnsigned {
            fn sequence_released(&self, _: &AttemptRef) -> bool {
                false
            }
            fn unsigned_identity(&self, _: &str, _: i64, _: &str) -> Option<[u8; 32]> {
                self.0
            }
        }
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let max_time_s = NOW / 1_000 + 60;
        let (source, _unsigned_xdr, unsigned_sha, signed_sha, tx_hash, signed_xdr) =
            build_classic_pair([0x51; 32], 201, max_time_s, 100);
        let signed_hex = stellar_agent_core::hex::encode(&signed_sha);
        let tx_hex = stellar_agent_core::hex::encode(&tx_hash);

        let seed_orphan =
            |fx: &Fx, with_unsigned: bool, with_wire_record: bool, corrupt_wire_digest: bool| {
                let receipts =
                    ReceiptStore::open_at(fx.store.path().parent().unwrap(), "ops").unwrap();
                assert!(matches!(
                    receipts
                        .begin_submission_releasing(
                            PairExclusionPolicy::Ordinary,
                            &signed_hex,
                            &tx_hex,
                            &source,
                            201,
                            max_time_s,
                            10,
                            None,
                            &OptUnsigned(with_unsigned.then_some(unsigned_sha)),
                        )
                        .unwrap(),
                    BeginSubmissionOutcome::Recorded
                ));
                receipts.mark_submitted(&signed_hex).unwrap();
                if with_wire_record {
                    let mut hold = super::super::SubmissionHold {
                        destinations: Default::default(),
                        chain_scope: super::super::ChainScope::for_chain(
                            stellar_agent_core::profile::caip2::Caip2::Mainnet,
                        ),
                        id: signed_hex.clone(),
                        tx_hash: tx_hex.clone(),
                        source: source.clone(),
                        sequence: 201,
                        max_time: max_time_s,
                        pending_since_ms: NOW,
                        submission_ledger: 10,
                        submission_anchor: None,
                        operator_required: false,
                    };
                    if corrupt_wire_digest {
                        hold.id = "aa".repeat(32);
                    }
                    let entry = WindowEntry::new(
                        StateKey::new("ops", 1, "native", 86_400),
                        NOW,
                        50,
                        WindowLimit::Amount {
                            asset: "native".to_owned(),
                            window: "1d".to_owned(),
                            max_stroops: 1_000,
                        },
                    );
                    fx.store
                        .record_pending(&fx.profile, &[entry], &hold)
                        .unwrap();
                    if with_unsigned {
                        fx.rewrite(|wire| {
                            for r in wire.entries.iter_mut().flat_map(|b| &mut b.records) {
                                r.unsigned_envelope_sha256 = Some(unsigned_sha);
                                r.signed_envelope_sha256 = Some(signed_sha);
                            }
                        });
                    }
                }
                receipts
            };

        // 1. Missing authenticated WireRecord + primary-only SUCCESS (zero attempts):
        //    must stay UNKNOWN with MissingProvenance diagnostic, never primary SUCCESS.
        {
            let mut fx = Fx::new();
            let receipts_dir =
                stellar_agent_core::profile::receipt::default_receipts_dir().unwrap();
            fx.store = fx.store.with_receipts_dir(receipts_dir.clone());
            let receipts = ReceiptStore::open_at(&receipts_dir, "ops").unwrap();
            assert!(matches!(
                receipts
                    .begin_submission_releasing(
                        PairExclusionPolicy::Ordinary,
                        &signed_hex,
                        &tx_hex,
                        &source,
                        201,
                        max_time_s,
                        10,
                        None,
                        &OptUnsigned(None),
                    )
                    .unwrap(),
                BeginSubmissionOutcome::Recorded
            ));
            receipts.mark_submitted(&signed_hex).unwrap();
            let primary = endpoint(60, max_time_s - 5).await;
            let oracle = endpoint(60, max_time_s - 5).await;
            mount(
                &primary,
                "getTransaction",
                json!({
                    "status": "SUCCESS",
                    "ledger": 59,
                    "createdAt": (max_time_s - 5).to_string(),
                    "txHash": tx_hex,
                    "envelopeXdr": signed_xdr,
                    "resultXdr": result_text(true, 100),
                    "latestLedger": 60,
                    "oldestLedger": 1,
                }),
            )
            .await;
            mount(
                &oracle,
                "getTransaction",
                json!({"status": "NOT_FOUND", "latestLedger": 60, "oldestLedger": 1}),
            )
            .await;
            let p_client = StellarRpcClient::new(&primary.uri()).unwrap();
            let o_client = StellarRpcClient::new(&oracle.uri()).unwrap();
            let writer =
                crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
            let outcome = crate::submission_flow::transaction_status(
                crate::submission_flow::StatusRequest {
                    profile: &fx.profile,
                    profile_name: "ops",
                    tx_hash: &tx_hex,
                    window: &fx.store,
                    client: &p_client,
                    oracle: Some(&o_client),
                    retry_recovery: true,
                    surface: RecoverySurface::CliStatus,
                },
                || Ok(fx.store.path().parent().unwrap().join("approvals")),
                || Ok(Arc::clone(&writer)),
            )
            .await
            .unwrap();
            assert_eq!(outcome.chain_status, "UNKNOWN");
            assert_eq!(outcome.ledger, None);
            assert_eq!(
                receipts.get(&signed_hex).unwrap().unwrap().status,
                ReceiptStatus::Pending
            );
            // Same-pair refusal still holds.
            assert!(matches!(
                receipts
                    .begin_submission_releasing(
                        PairExclusionPolicy::Checked,
                        &"bb".repeat(32),
                        &"cc".repeat(32),
                        &source,
                        201,
                        0,
                        20,
                        None,
                        &OperationStatus::new(&fx.store, &fx.profile),
                    )
                    .unwrap(),
                BeginSubmissionOutcome::DuplicateSequence(_)
            ));
        }

        // 2. Digest mismatch in WireRecord stays held.
        {
            let fx = Fx::new();
            let _receipts = seed_orphan(&fx, false, true, true);
            let after_expiry = max_time_s + 20;
            fx.clock.set(after_expiry * 1_000);
            let primary = endpoint(65, after_expiry).await;
            let oracle = endpoint(65, after_expiry).await;
            let nf = json!({"status": "NOT_FOUND", "latestLedger": 65, "oldestLedger": 1, "latestLedgerCloseTime": after_expiry.to_string(), "oldestLedgerCloseTime": "1"});
            mount(&primary, "getTransaction", nf.clone()).await;
            mount(&oracle, "getTransaction", nf).await;
            let p_client = StellarRpcClient::new(&primary.uri()).unwrap();
            let o_client = StellarRpcClient::new(&oracle.uri()).unwrap();
            let writer =
                crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
            let _ = recover_outcomes_committed(
                &fx.store,
                &fx.profile,
                EndpointPair::from_clients(&p_client, Some(&o_client)),
                &writer,
                Some(&tx_hash),
                true,
                RecoverySurface::Dispatch,
                &mut crate::policy_state::CommittedBatch::default(),
            )
            .await
            .unwrap();
            assert!(!OperationStatus::new(&fx.store, &fx.profile).pair_released(
                &source,
                201,
                EnvelopeIdentity::LegacySigned(signed_sha),
            ));
        }

        // 3. Verified LegacySigned (no unsigned digest) and Unsigned orphan recovery
        //    under BOTH paired inclusion and paired post-expiry sequence evidence.
        for with_unsigned in [false, true] {
            for inclusion in [true, false] {
                let fx = Fx::new();
                let receipts = seed_orphan(&fx, with_unsigned, true, false);
                // Before recovery, checked receipt claim refuses.
                assert!(matches!(
                    receipts
                        .begin_submission_releasing(
                            PairExclusionPolicy::Checked,
                            &"dd".repeat(32),
                            &"ee".repeat(32),
                            &source,
                            201,
                            0,
                            20,
                            None,
                            &OperationStatus::new(&fx.store, &fx.profile),
                        )
                        .unwrap(),
                    BeginSubmissionOutcome::DuplicateSequence(_)
                ));
                let close = if inclusion {
                    max_time_s - 5
                } else {
                    max_time_s + 20
                };
                fx.clock.set(if inclusion {
                    (max_time_s + 6) * 1_000
                } else {
                    close * 1_000
                });
                let primary = endpoint(70, close).await;
                let oracle = endpoint(70, close).await;
                let body = if inclusion {
                    json!({
                        "status": "SUCCESS",
                        "ledger": 68,
                        "createdAt": close.to_string(),
                        "txHash": tx_hex,
                        "envelopeXdr": signed_xdr,
                        "resultXdr": result_text(true, 100),
                        "latestLedger": 70,
                        "oldestLedger": 1,
                    })
                } else {
                    json!({"status": "NOT_FOUND", "latestLedger": 70, "oldestLedger": 1, "latestLedgerCloseTime": close.to_string(), "oldestLedgerCloseTime": "1"})
                };
                mount(&primary, "getTransaction", body.clone()).await;
                mount(&oracle, "getTransaction", body).await;
                let p_client = StellarRpcClient::new(&primary.uri()).unwrap();
                let o_client = StellarRpcClient::new(&oracle.uri()).unwrap();
                let writer =
                    crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
                let report = recover_outcomes_committed(
                    &fx.store,
                    &fx.profile,
                    EndpointPair::from_clients(&p_client, Some(&o_client)),
                    &writer,
                    Some(&tx_hash),
                    true,
                    RecoverySurface::Dispatch,
                    &mut crate::policy_state::CommittedBatch::default(),
                )
                .await
                .unwrap();
                let subj = report.subject.expect("subject result");
                if inclusion {
                    assert_eq!(subj.chain_status(), ("SUCCESS", Some(68)));
                } else {
                    assert_eq!(subj.chain_status(), ("UNKNOWN", None));
                    assert!(subj.sequence_released);
                }
                // Reopen without creating any operation record.
                let reopened = PersistedWindowStore::at_path(fx.store.path().to_path_buf());
                assert!(
                    reopened
                        .read_for_inspection(&fx.profile)
                        .unwrap()
                        .unwrap()
                        .operations
                        .is_none(),
                    "orphan escape must not fabricate a business-operation record"
                );
                let status = OperationStatus::new(&reopened, &fx.profile);
                if with_unsigned {
                    assert!(status.pair_released(
                        &source,
                        201,
                        EnvelopeIdentity::Unsigned(unsigned_sha),
                    ));
                    assert!(
                        !status.pair_released(
                            &source,
                            201,
                            EnvelopeIdentity::LegacySigned(signed_sha),
                        ),
                        "LegacySigned must not match an Unsigned release"
                    );
                } else {
                    assert!(status.pair_released(
                        &source,
                        201,
                        EnvelopeIdentity::LegacySigned(signed_sha),
                    ));
                    assert!(!status.pair_released(
                        &source,
                        201,
                        EnvelopeIdentity::Unsigned(unsigned_sha),
                    ));
                }
                // Real SequenceReleases now admits B at (source, 201)!
                assert!(matches!(
                    receipts
                        .begin_submission_releasing(
                            PairExclusionPolicy::Checked,
                            &"dd".repeat(32),
                            &"ee".repeat(32),
                            &source,
                            201,
                            0,
                            20,
                            None,
                            &status,
                        )
                        .unwrap(),
                    BeginSubmissionOutcome::Recorded
                ));
            }
        }
    }

    /// Under `PairExclusionPolicy::Checked`, every claimant needs checked release
    /// evidence before another operation acquires the `(source, sequence)` pair.
    /// Under that policy, operator clear alone leaves
    /// ownership intact across reopen.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_pair_gate_checks_every_claimant_and_release() {
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::receipt::{
            BeginSubmissionOutcome, PairExclusionPolicy, ReceiptStatus, ReceiptStore,
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let max_time_s = NOW / 1_000 + 60;
        let (source, unsigned_xdr_a, unsigned_a, signed_a, tx_a, _) =
            build_classic_pair([0x61; 32], 301, max_time_s, 100);
        let (_, _, unsigned_b, signed_b, tx_b, _) =
            build_classic_pair([0x61; 32], 301, max_time_s + 5, 200);
        let (_, _, unsigned_c, signed_c, tx_c, _) =
            build_classic_pair([0x61; 32], 301, max_time_s + 10, 300);

        let signed_a_hex = stellar_agent_core::hex::encode(&signed_a);
        let tx_a_hex = stellar_agent_core::hex::encode(&tx_a);
        let signed_b_hex = stellar_agent_core::hex::encode(&signed_b);
        let tx_b_hex = stellar_agent_core::hex::encode(&tx_b);
        let signed_c_hex = stellar_agent_core::hex::encode(&signed_c);
        let tx_c_hex = stellar_agent_core::hex::encode(&tx_c);

        for reverse in [false, true] {
            let mut fx = Fx::new();
            let receipts_dir = fx.store.path().parent().unwrap().to_path_buf();
            let receipts = ReceiptStore::open_at(&receipts_dir, "ops").unwrap();

            // Claimant A: real operation-linked exposed attempt + receipt.
            let handle_a = fx.open_new(&super::super::operations::OpenRequest {
                business_id: Some(
                    super::super::operations::BusinessId::parse(if reverse {
                        "multi-a-rev"
                    } else {
                        "multi-a-fwd"
                    })
                    .unwrap(),
                ),
                tool: super::super::operations::OperationTool::CliPay,
                kind: super::super::operations::OperationKind::Pay,
                intent: super::super::operations::IntentSlot::Envelope {
                    unsigned_envelope_sha256: unsigned_a,
                    intent_digest: unsigned_a,
                    max_time: max_time_s,
                },
                envelope_xdr: Some(unsigned_xdr_a.clone()),
                prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
                rule_ttl_ms: None,
            });
            let req_a = fx.operation_mint_request(
                &handle_a,
                super::super::ledger::DomainBinding::Transaction {
                    unsigned_envelope_sha256: unsigned_a,
                    tx_hash: tx_a,
                    source: source.clone(),
                    sequence: 301,
                    max_time: Some(max_time_s),
                },
                fx.policy(),
                vec![],
            );
            let started_a = fx
                .recorder()
                .begin_attempt(
                    &handle_a,
                    &super::super::operations::AttemptRequest {
                        envelope: Some(super::super::operations::AttemptEnvelope {
                            xdr: unsigned_xdr_a.clone(),
                            unsigned_envelope_sha256: unsigned_a,
                        }),
                        authorization: super::super::operations::AttemptAuthorization::Mint(
                            Box::new(req_a.clone()),
                        ),
                        send_by_ms: max_time_s * 1_000,
                    },
                )
                .unwrap();
            fx.claim(&req_a, started_a.minted.as_ref().unwrap());
            receipts
                .begin_submission_releasing(
                    PairExclusionPolicy::Ordinary,
                    &signed_a_hex,
                    &tx_a_hex,
                    &source,
                    301,
                    max_time_s,
                    10,
                    None,
                    &OperationStatus::new(&fx.store, &fx.profile),
                )
                .unwrap();
            receipts.mark_submitted(&signed_a_hex).unwrap();
            // Mark A as unchecked Success in the receipt file so Ordinary policy
            // permits seeding a legacy second claimant B at the same pair while
            // Checked policy still treats BOTH A and B as unreleased claimants.
            receipts
                .finalize(&signed_a_hex, ReceiptStatus::Success, Some(10))
                .unwrap();
            fx.recorder()
                .expose(
                    handle_a.id(),
                    1,
                    &ExposureIdentity::Classic {
                        envelope_sha256: signed_a,
                        tx_hash: tx_a,
                        sequence: 301,
                        max_time: max_time_s,
                        receipt: signed_a_hex.clone(),
                    },
                    Some(10),
                )
                .unwrap();
            fx.recorder()
                .transition(
                    handle_a.id(),
                    Some(1),
                    OperationState::SentOutcomeUnknown,
                    &super::super::operations::TransitionEvidence::default(),
                )
                .unwrap();

            // Claimant B: legacy orphan receipt + matching WireRecord hold at the SAME pair.
            receipts
                .begin_submission_releasing(
                    PairExclusionPolicy::Ordinary,
                    &signed_b_hex,
                    &tx_b_hex,
                    &source,
                    301,
                    max_time_s + 5,
                    11,
                    None,
                    &OperationStatus::new(&fx.store, &fx.profile),
                )
                .unwrap();
            receipts.mark_submitted(&signed_b_hex).unwrap();
            let hold_b = super::super::SubmissionHold {
                destinations: Default::default(),
                chain_scope: super::super::ChainScope::for_chain(
                    stellar_agent_core::profile::caip2::Caip2::Mainnet,
                ),
                id: signed_b_hex.clone(),
                tx_hash: tx_b_hex.clone(),
                source: source.clone(),
                sequence: 301,
                max_time: max_time_s + 5,
                pending_since_ms: NOW,
                submission_ledger: 11,
                submission_anchor: None,
                operator_required: false,
            };
            let entry_b = WindowEntry::new(
                StateKey::new("ops", 1, "native", 86_400),
                NOW,
                50,
                WindowLimit::Amount {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000,
                },
            );
            fx.store
                .record_pending(&fx.profile, &[entry_b], &hold_b)
                .unwrap();
            // Operator clear of B alone must NOT release B.
            receipts.clear_by_operator(&signed_b_hex).unwrap();

            let req_c = fx.mint_request(
                super::super::ledger::DomainBinding::Transaction {
                    unsigned_envelope_sha256: unsigned_c,
                    tx_hash: tx_c,
                    source: source.clone(),
                    sequence: 301,
                    max_time: Some(max_time_s + 10),
                },
                fx.policy(),
                vec![],
            );
            assert!(matches!(
                fx.store.mint_authorization(&fx.profile, &req_c),
                Err(WindowStoreError::DuplicateSequence { .. })
            ));

            let release_a = |fx: &mut Fx| {
                fx.recorder()
                    .record_evidence(
                        handle_a.id(),
                        1,
                        &EvidenceInput {
                            sequence_released: Some(SequenceReleaseInput {
                                primary_ledger: 300,
                                witness_ledger: 300,
                                min_close_time_ms: NOW,
                            }),
                            ..EvidenceInput::default()
                        },
                    )
                    .unwrap();
            };
            let release_b = |fx: &mut Fx| {
                let status = OperationStatus::new(&fx.store, &fx.profile);
                let (generation, subjects) = status.detached_snapshot(Some(&tx_b)).unwrap();
                let subj = subjects
                    .into_iter()
                    .find(|s| s.tx_hash == tx_b)
                    .expect("legacy claimant B must appear in detached_snapshot");
                let binding = subj.recovery_binding().expect("B recovery binding");
                let run = WireRecoveryRun {
                    version: 1,
                    exposure: binding,
                    phase: RecoveryRunPhase::Stopped,
                    run_started_ms: NOW,
                    run_deadline_ms: NOW + 60_000,
                    automatic_runs: 1,
                    consecutive_stops: 1,
                    stop: None,
                    scan: None,
                };
                let proof = CheckedSubjectDecision {
                    subject: subj.key,
                    generation,
                    transition: None,
                    sequence: Some(SequenceReleaseInput {
                        primary_ledger: 301,
                        witness_ledger: 301,
                        min_close_time_ms: NOW,
                    }),
                    digest: [0xbb; 32],
                    ledgers: (301, 301),
                };
                fx.recorder()
                    .write_detached_recovery(
                        RecoverySurface::Dispatch,
                        generation,
                        &subj,
                        &run,
                        Some(&proof),
                    )
                    .unwrap();
            };

            if !reverse {
                release_a(&mut fx);
                let reopened = PersistedWindowStore::at_path(fx.store.path().to_path_buf());
                assert!(matches!(
                    reopened.mint_authorization(&fx.profile, &req_c),
                    Err(WindowStoreError::DuplicateSequence { tx_hash }) if tx_hash == tx_b
                ));
                release_b(&mut fx);
            } else {
                release_b(&mut fx);
                let reopened = PersistedWindowStore::at_path(fx.store.path().to_path_buf());
                assert!(matches!(
                    reopened.mint_authorization(&fx.profile, &req_c),
                    Err(WindowStoreError::DuplicateSequence { tx_hash }) if tx_hash == tx_a
                ));
                release_a(&mut fx);
            }

            // Reopen and confirm fresh independent C mints and claims cleanly.
            let reopened = PersistedWindowStore::at_path(fx.store.path().to_path_buf());
            assert!(reopened.mint_authorization(&fx.profile, &req_c).is_ok());
            assert!(matches!(
                receipts
                    .begin_submission_releasing(
                        PairExclusionPolicy::Checked,
                        &signed_c_hex,
                        &tx_c_hex,
                        &source,
                        301,
                        max_time_s + 10,
                        20,
                        None,
                        &OperationStatus::new(&reopened, &fx.profile),
                    )
                    .unwrap(),
                BeginSubmissionOutcome::Recorded
            ));
            let _ = unsigned_b;
        }

        // Legacy WireRecord-only claimant (no receipt and no WireAuthorization)
        // must still block checked pair admission with DuplicateSequence.
        {
            let fx = Fx::new();
            let hold_only = super::super::SubmissionHold {
                destinations: Default::default(),
                chain_scope: super::super::ChainScope::for_chain(
                    stellar_agent_core::profile::caip2::Caip2::Mainnet,
                ),
                id: signed_b_hex.clone(),
                tx_hash: tx_b_hex.clone(),
                source: source.clone(),
                sequence: 302,
                max_time: max_time_s + 5,
                pending_since_ms: NOW,
                submission_ledger: 11,
                submission_anchor: None,
                operator_required: false,
            };
            let entry_only = WindowEntry::new(
                StateKey::new("ops", 1, "native", 86_400),
                NOW,
                50,
                WindowLimit::Amount {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000,
                },
            );
            fx.store
                .record_pending(&fx.profile, &[entry_only], &hold_only)
                .unwrap();
            let req_d = fx.mint_request(
                super::super::ledger::DomainBinding::Transaction {
                    unsigned_envelope_sha256: unsigned_c,
                    tx_hash: tx_c,
                    source: source.clone(),
                    sequence: 302,
                    max_time: Some(max_time_s + 10),
                },
                fx.policy(),
                vec![],
            );
            assert!(
                matches!(
                    fx.store.mint_authorization(&fx.profile, &req_d),
                    Err(WindowStoreError::DuplicateSequence { tx_hash }) if tx_hash == tx_b
                ),
                "legacy WireRecord-only claimant must refuse checked mint"
            );
        }
    }

    /// An exposed `Sending` attempt crashed before its outcome callback moves
    /// to `SentOutcomeUnknown` on crash recovery without releasing pair
    /// ownership or budget holds, and settles once paired finality is proved.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn exposed_sending_crash_recovers_to_unknown_and_settles() {
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::receipt::{
            BeginSubmissionOutcome, PairExclusionPolicy, ReceiptStore,
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let max_time_s = NOW / 1_000 + 60;
        let (source, unsigned_xdr, unsigned_sha, signed_sha, tx_hash, signed_xdr) =
            build_classic_pair([0x61; 32], 401, max_time_s, 100);
        let (_, _, unsigned_b, _, tx_b, _) =
            build_classic_pair([0x61; 32], 401, max_time_s + 10, 101);
        let signed_hex = stellar_agent_core::hex::encode(&signed_sha);
        let tx_hex = stellar_agent_core::hex::encode(&tx_hash);

        let mut fx = Fx::new();
        let receipts_dir = stellar_agent_core::profile::receipt::default_receipts_dir().unwrap();
        fx.store = fx.store.with_receipts_dir(receipts_dir.clone());
        let handle = fx.open_new(&super::super::operations::OpenRequest {
            business_id: Some(
                super::super::operations::BusinessId::parse("exposed-sending-crash").unwrap(),
            ),
            tool: super::super::operations::OperationTool::CliPay,
            kind: super::super::operations::OperationKind::Pay,
            intent: super::super::operations::IntentSlot::Envelope {
                unsigned_envelope_sha256: unsigned_sha,
                intent_digest: unsigned_sha,
                max_time: max_time_s,
            },
            envelope_xdr: Some(unsigned_xdr.clone()),
            prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
            rule_ttl_ms: None,
        });
        let entry = WindowEntry::new(
            StateKey::new("ops", 1, "native", 86_400),
            NOW,
            40,
            WindowLimit::Amount {
                asset: "native".to_owned(),
                window: "1d".to_owned(),
                max_stroops: 1_000,
            },
        );
        let req = fx.operation_mint_request(
            &handle,
            super::super::ledger::DomainBinding::Transaction {
                unsigned_envelope_sha256: unsigned_sha,
                tx_hash,
                source: source.clone(),
                sequence: 401,
                max_time: Some(max_time_s),
            },
            fx.policy(),
            vec![entry],
        );
        let started = fx
            .recorder()
            .begin_attempt(
                &handle,
                &super::super::operations::AttemptRequest {
                    envelope: Some(super::super::operations::AttemptEnvelope {
                        xdr: unsigned_xdr,
                        unsigned_envelope_sha256: unsigned_sha,
                    }),
                    authorization: super::super::operations::AttemptAuthorization::Mint(Box::new(
                        req.clone(),
                    )),
                    send_by_ms: max_time_s * 1_000,
                },
            )
            .unwrap();
        let minted = started.minted.unwrap();
        fx.claim(&req, &minted);

        // Persist receipt and exposure while leaving the operation in `Sending`
        // (simulating crash before the outcome callback).
        let receipts = ReceiptStore::open_at(&receipts_dir, "ops").unwrap();
        assert!(matches!(
            receipts
                .begin_submission_releasing(
                    PairExclusionPolicy::Checked,
                    &signed_hex,
                    &tx_hex,
                    &source,
                    401,
                    max_time_s,
                    10,
                    None,
                    &OperationStatus::new(&fx.store, &fx.profile),
                )
                .unwrap(),
            BeginSubmissionOutcome::Recorded
        ));
        fx.recorder()
            .expose(
                handle.id(),
                1,
                &ExposureIdentity::Classic {
                    envelope_sha256: signed_sha,
                    tx_hash,
                    sequence: 401,
                    max_time: max_time_s,
                    receipt: signed_hex.clone(),
                },
                Some(10),
            )
            .unwrap();
        assert_eq!(fx.record(handle.id()).state, OperationState::Sending);
        assert_eq!(
            OperationStatus::new(&fx.store, &fx.profile)
                .outcome_snapshot(Some(&tx_hash))
                .unwrap()
                .len(),
            1,
            "classic_selectable must directly expose a crashed exposed Sending attempt"
        );

        // Pre-due recovery promotes exposed Sending -> SentOutcomeUnknown while
        // keeping pair exclusion and budget holds intact.
        let primary = endpoint(55, max_time_s - 5).await;
        let oracle = endpoint(55, max_time_s - 5).await;
        let p_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let o_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let writer = crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
        let mut committed = crate::policy_state::CommittedBatch::default();
        let _report = recover_outcomes_committed(
            &fx.store,
            &fx.profile,
            EndpointPair::from_clients(&p_client, Some(&o_client)),
            &writer,
            Some(&tx_hash),
            false,
            RecoverySurface::Dispatch,
            &mut committed,
        )
        .await
        .unwrap();
        let rec = fx.record(handle.id());
        assert_eq!(rec.state, OperationState::SentOutcomeUnknown);
        assert_eq!(
            rec.attempts[0].outcome,
            Some(OperationState::SentOutcomeUnknown)
        );
        assert_eq!(rec.result.as_ref().and_then(|r| r.tx_hash), Some(tx_hash));
        let wire = fx.store.read_for_inspection(&fx.profile).unwrap().unwrap();
        assert!(wire.pair_releases.is_empty());
        assert_eq!(
            wire.holds.iter().map(|h| h.amount).sum::<i128>(),
            40,
            "budget hold must stay intact before finality"
        );
        let req_b = fx.mint_request(
            super::super::ledger::DomainBinding::Transaction {
                unsigned_envelope_sha256: unsigned_b,
                tx_hash: tx_b,
                source: source.clone(),
                sequence: 401,
                max_time: Some(max_time_s + 10),
            },
            fx.policy(),
            vec![],
        );
        assert!(matches!(
            fx.store.mint_authorization(&fx.profile, &req_b),
            Err(WindowStoreError::DuplicateSequence { tx_hash: blocking }) if blocking == tx_hash
        ));

        // At due time with paired inclusion, the recovered attempt settles and frees the pair.
        fx.clock.set((max_time_s + 6) * 1_000);
        let primary_ok = endpoint(60, max_time_s - 5).await;
        let oracle_ok = endpoint(60, max_time_s - 5).await;
        let agreed = json!({
            "status": "SUCCESS",
            "ledger": 58,
            "createdAt": (max_time_s - 5).to_string(),
            "txHash": tx_hex,
            "envelopeXdr": signed_xdr,
            "resultXdr": result_text(true, 100),
            "latestLedger": 60,
            "oldestLedger": 1,
        });
        mount(&primary_ok, "getTransaction", agreed.clone()).await;
        mount(&oracle_ok, "getTransaction", agreed).await;
        let p_ok = StellarRpcClient::new(&primary_ok.uri()).unwrap();
        let o_ok = StellarRpcClient::new(&oracle_ok.uri()).unwrap();
        let _settled = recover_outcomes_committed(
            &fx.store,
            &fx.profile,
            EndpointPair::from_clients(&p_ok, Some(&o_ok)),
            &writer,
            Some(&tx_hash),
            false,
            RecoverySurface::Dispatch,
            &mut crate::policy_state::CommittedBatch::default(),
        )
        .await
        .unwrap();
        let rec = fx.record(handle.id());
        assert_eq!(rec.state, OperationState::Succeeded);
        assert_eq!(rec.result.as_ref().and_then(|r| r.ledger), Some(58));
        assert!(fx.store.mint_authorization(&fx.profile, &req_b).is_ok());

        // Direct commit_decision on a crashed exposed Sending attempt (without
        // prior pre-due promotion) also steps Sending -> SentOutcomeUnknown -> Succeeded.
        let max_time_2 = max_time_s + 120;
        let (_, unsigned_xdr_2, unsigned_sha_2, signed_sha_2, tx_hash_2, _) =
            build_classic_pair([0x61; 32], 402, max_time_2, 102);
        let signed_hex_2 = stellar_agent_core::hex::encode(&signed_sha_2);
        let handle_2 = fx.open_new(&super::super::operations::OpenRequest {
            business_id: Some(
                super::super::operations::BusinessId::parse("exposed-sending-direct-decision")
                    .unwrap(),
            ),
            tool: super::super::operations::OperationTool::CliPay,
            kind: super::super::operations::OperationKind::Pay,
            intent: super::super::operations::IntentSlot::Envelope {
                unsigned_envelope_sha256: unsigned_sha_2,
                intent_digest: unsigned_sha_2,
                max_time: max_time_2,
            },
            envelope_xdr: Some(unsigned_xdr_2.clone()),
            prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
            rule_ttl_ms: None,
        });
        let req_2 = fx.operation_mint_request(
            &handle_2,
            super::super::ledger::DomainBinding::Transaction {
                unsigned_envelope_sha256: unsigned_sha_2,
                tx_hash: tx_hash_2,
                source: source.clone(),
                sequence: 402,
                max_time: Some(max_time_2),
            },
            fx.policy(),
            vec![],
        );
        let started_2 = fx
            .recorder()
            .begin_attempt(
                &handle_2,
                &super::super::operations::AttemptRequest {
                    envelope: Some(super::super::operations::AttemptEnvelope {
                        xdr: unsigned_xdr_2,
                        unsigned_envelope_sha256: unsigned_sha_2,
                    }),
                    authorization: super::super::operations::AttemptAuthorization::Mint(Box::new(
                        req_2.clone(),
                    )),
                    send_by_ms: max_time_2 * 1_000,
                },
            )
            .unwrap();
        fx.claim(&req_2, started_2.minted.as_ref().unwrap());
        fx.recorder()
            .expose(
                handle_2.id(),
                1,
                &ExposureIdentity::Classic {
                    envelope_sha256: signed_sha_2,
                    tx_hash: tx_hash_2,
                    sequence: 402,
                    max_time: max_time_2,
                    receipt: signed_hex_2,
                },
                Some(10),
            )
            .unwrap();
        let snap_2 = OperationStatus::new(&fx.store, &fx.profile)
            .outcome_snapshot(Some(&tx_hash_2))
            .unwrap()
            .pop()
            .expect("exposed Sending attempt selectable for direct decision");
        let decision_2 = CheckedRecoveryDecision::new(
            &snap_2,
            [0x44; 32],
            (61, 61),
            DecidedTransition::Succeeded(AgreedOutcome {
                status: "SUCCESS".to_owned(),
                ledger: 61,
                created_at: max_time_s - 5,
                result_xdr: result_text(true, 100),
                envelope_xdr_sha256: signed_sha_2,
            }),
            super::super::operations::RecoveryUpdate::default(),
        )
        .expect("checked decision");
        fx.recorder().commit_decision(&decision_2).unwrap();
        let rec_2 = fx.record(handle_2.id());
        assert_eq!(rec_2.state, OperationState::Succeeded);
        assert!(
            rec_2
                .history
                .iter()
                .any(|step| step.from == Some(OperationState::Sending)
                    && step.to == OperationState::SentOutcomeUnknown),
            "direct commit_decision must step Sending -> SentOutcomeUnknown: {:?}",
            rec_2.history
        );

        // Direct record_evidence on a crashed exposed Sending attempt also
        // promotes it to SentOutcomeUnknown without needing recover_reported first.
        let max_time_3 = max_time_s + 240;
        let (_, unsigned_xdr_3, unsigned_sha_3, signed_sha_3, tx_hash_3, _) =
            build_classic_pair([0x61; 32], 403, max_time_3, 100);
        let signed_hex_3 = stellar_agent_core::hex::encode(&signed_sha_3);
        let handle_3 = fx.open_new(&super::super::operations::OpenRequest {
            business_id: Some(
                super::super::operations::BusinessId::parse("sending-direct-evidence").unwrap(),
            ),
            tool: super::super::operations::OperationTool::CliPay,
            kind: super::super::operations::OperationKind::Pay,
            intent: super::super::operations::IntentSlot::Envelope {
                unsigned_envelope_sha256: unsigned_sha_3,
                intent_digest: unsigned_sha_3,
                max_time: max_time_3,
            },
            envelope_xdr: Some(unsigned_xdr_3.clone()),
            prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
            rule_ttl_ms: None,
        });
        let req_3 = fx.operation_mint_request(
            &handle_3,
            super::super::ledger::DomainBinding::Transaction {
                unsigned_envelope_sha256: unsigned_sha_3,
                tx_hash: tx_hash_3,
                source: source.clone(),
                sequence: 403,
                max_time: Some(max_time_3),
            },
            fx.policy(),
            vec![],
        );
        let started_3 = fx
            .recorder()
            .begin_attempt(
                &handle_3,
                &super::super::operations::AttemptRequest {
                    envelope: Some(super::super::operations::AttemptEnvelope {
                        xdr: unsigned_xdr_3,
                        unsigned_envelope_sha256: unsigned_sha_3,
                    }),
                    authorization: super::super::operations::AttemptAuthorization::Mint(Box::new(
                        req_3.clone(),
                    )),
                    send_by_ms: max_time_3 * 1_000,
                },
            )
            .unwrap();
        fx.claim(&req_3, started_3.minted.as_ref().unwrap());
        fx.recorder()
            .expose(
                handle_3.id(),
                1,
                &ExposureIdentity::Classic {
                    envelope_sha256: signed_sha_3,
                    tx_hash: tx_hash_3,
                    sequence: 403,
                    max_time: max_time_3,
                    receipt: signed_hex_3,
                },
                Some(10),
            )
            .unwrap();
        fx.recorder()
            .record_evidence(
                handle_3.id(),
                1,
                &super::super::operations::EvidenceInput::default(),
            )
            .unwrap();
        let rec_3 = fx.record(handle_3.id());
        assert_eq!(
            rec_3.state,
            OperationState::SentOutcomeUnknown,
            "direct record_evidence on crashed exposed Sending must promote to SentOutcomeUnknown"
        );
    }

    /// For a consumed orphan with no operation, a binding without `max_time` and
    /// a signed-keyed legacy row, checked inclusion restores the row's
    /// authenticated identities. The release retains both `Unsigned` and
    /// `LegacySigned` tags, and the pair admits a successor.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn legacy_consumed_orphan_recovery_upgrades_row_and_unblocks_successor() {
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::receipt::{
            BeginSubmissionOutcome, EnvelopeIdentity, PairExclusionPolicy, ReceiptStore,
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let max_time_s = NOW / 1_000 + 60;
        let (source, _unsigned_xdr, unsigned_sha, signed_sha, tx_hash, signed_xdr) =
            build_classic_pair([0x62; 32], 402, max_time_s, 100);
        let (_, _, unsigned_b, _, tx_b, _) =
            build_classic_pair([0x62; 32], 402, max_time_s + 10, 101);
        let signed_hex = stellar_agent_core::hex::encode(&signed_sha);
        let tx_hex = stellar_agent_core::hex::encode(&tx_hash);

        let mut fx = Fx::new();
        let receipts_dir = stellar_agent_core::profile::receipt::default_receipts_dir().unwrap();
        fx.store = fx.store.with_receipts_dir(receipts_dir.clone());
        let entry = WindowEntry::new(
            StateKey::new("ops", 1, "native", 86_400),
            NOW,
            50,
            WindowLimit::Amount {
                asset: "native".to_owned(),
                window: "1d".to_owned(),
                max_stroops: 1_000,
            },
        );
        let req_a = fx.mint_request(
            super::super::ledger::DomainBinding::Transaction {
                unsigned_envelope_sha256: unsigned_sha,
                tx_hash,
                source: source.clone(),
                sequence: 402,
                max_time: Some(max_time_s),
            },
            fx.policy(),
            vec![entry],
        );
        let minted_a = fx.store.mint_authorization(&fx.profile, &req_a).unwrap();
        fx.claim(&req_a, &minted_a);
        let submission = super::super::ledger::SubmissionBinding {
            destinations: Default::default(),
            chain_scope: Some(super::super::ChainScope::for_chain(
                stellar_agent_core::profile::caip2::Caip2::Mainnet,
            )),
            fee_bump: None,
            envelope_hash: signed_sha,
            tx_hash,
            source: source.clone(),
            sequence: 402,
            max_time: max_time_s,
            pending_since_ms: NOW,
            submission_ledger: 10,
            submission_anchor: None,
        };
        fx.store
            .consume_authorization(
                &fx.profile,
                minted_a.id,
                &fx.consume_expect(&req_a, &minted_a),
                &super::super::ledger::ConsumptionBinding::Transaction(submission),
            )
            .unwrap();

        // Downgrade to exact legacy v21 shape: no binding max_time, no pair_owned,
        // legacy signed-keyed WireRecord without unsigned/signed/authorization_id,
        // and legacy receipt without unsigned_envelope_sha256.
        fx.rewrite(|wire| {
            wire.version = super::super::store::WIRE_VERSION_APPROVAL_PROVENANCE;
            for auth in &mut wire.authorizations {
                auth.pair_owned = false;
                if let super::super::ledger::DomainBinding::Transaction { max_time, .. } =
                    &mut auth.binding
                {
                    *max_time = None;
                }
            }
            for row in wire.entries.iter_mut().flat_map(|b| &mut b.records) {
                row.unsigned_envelope_sha256 = None;
                row.signed_envelope_sha256 = None;
                row.authorization_id = None;
            }
        });
        let receipts = ReceiptStore::open_at(&receipts_dir, "ops").unwrap();
        assert!(matches!(
            receipts
                .begin_submission_releasing(
                    PairExclusionPolicy::Ordinary,
                    &signed_hex,
                    &tx_hex,
                    &source,
                    402,
                    max_time_s,
                    10,
                    None,
                    &NoUnsigned,
                )
                .unwrap(),
            BeginSubmissionOutcome::Recorded
        ));
        receipts.mark_submitted(&signed_hex).unwrap();

        let req_b = fx.mint_request(
            super::super::ledger::DomainBinding::Transaction {
                unsigned_envelope_sha256: unsigned_b,
                tx_hash: tx_b,
                source: source.clone(),
                sequence: 402,
                max_time: Some(max_time_s + 10),
            },
            fx.policy(),
            vec![],
        );
        assert!(matches!(
            fx.store.mint_authorization(&fx.profile, &req_b),
            Err(WindowStoreError::DuplicateSequence { tx_hash: blocking }) if blocking == tx_hash
        ));

        // Checked paired inclusion recovers the legacy orphan, upgrades the row,
        // retains both Unsigned and LegacySigned tags, and unblocks B.
        fx.clock.set((max_time_s + 6) * 1_000);
        let primary = endpoint(70, max_time_s - 5).await;
        let oracle = endpoint(70, max_time_s - 5).await;
        let agreed = json!({
            "status": "SUCCESS",
            "ledger": 68,
            "createdAt": (max_time_s - 5).to_string(),
            "txHash": tx_hex,
            "envelopeXdr": signed_xdr,
            "resultXdr": result_text(true, 100),
            "latestLedger": 70,
            "oldestLedger": 1,
        });
        mount(&primary, "getTransaction", agreed.clone()).await;
        mount(&oracle, "getTransaction", agreed).await;
        let p_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let o_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let writer = crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
        let report = recover_outcomes_committed(
            &fx.store,
            &fx.profile,
            EndpointPair::from_clients(&p_client, Some(&o_client)),
            &writer,
            Some(&tx_hash),
            true,
            RecoverySurface::Dispatch,
            &mut crate::policy_state::CommittedBatch::default(),
        )
        .await
        .unwrap();
        let subj = report.subject.expect("detached subject result");
        assert_eq!(subj.chain_status(), ("SUCCESS", Some(68)));

        let status = OperationStatus::new(&fx.store, &fx.profile);
        assert!(status.pair_released(&source, 402, EnvelopeIdentity::Unsigned(unsigned_sha)));
        assert!(status.pair_released(&source, 402, EnvelopeIdentity::LegacySigned(signed_sha)));
        let wire = fx.store.read_for_inspection(&fx.profile).unwrap().unwrap();
        let row = wire
            .entries
            .iter()
            .flat_map(|b| &b.records)
            .find(|r| r.id == signed_hex)
            .expect("consumed row retained");
        assert_eq!(row.signed_envelope_sha256, Some(signed_sha));
        assert_eq!(row.unsigned_envelope_sha256, Some(unsigned_sha));
        assert_eq!(row.authorization_id, Some(minted_a.id));

        assert!(
            fx.store.mint_authorization(&fx.profile, &req_b).is_ok(),
            "checked legacy orphan recovery must unblock B"
        );
    }

    /// Legacy v21 consumed orphan recovery keeps the authenticated `max_time`
    /// bound from consumption and `WireRecord` so timed sequence-only recovery
    /// releases both tags and unblocks B, while conflicting bounds fail closed.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn legacy_consumed_orphan_timed_sequence_only_recovery_keeps_bound() {
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::receipt::{
            BeginSubmissionOutcome, EnvelopeIdentity, PairExclusionPolicy, ReceiptStore,
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let max_time_s = NOW / 1_000 + 60;
        let (source, _unsigned_xdr, unsigned_sha, signed_sha, tx_hash, _signed_xdr) =
            build_classic_pair([0x63; 32], 403, max_time_s, 100);
        let (_, _, unsigned_b, _, tx_b, _) =
            build_classic_pair([0x63; 32], 403, max_time_s + 10, 101);
        let signed_hex = stellar_agent_core::hex::encode(&signed_sha);
        let tx_hex = stellar_agent_core::hex::encode(&tx_hash);

        let mut fx = Fx::new();
        let receipts_dir = stellar_agent_core::profile::receipt::default_receipts_dir().unwrap();
        fx.store = fx.store.with_receipts_dir(receipts_dir.clone());
        let entry = WindowEntry::new(
            StateKey::new("ops", 1, "native", 86_400),
            NOW,
            50,
            WindowLimit::Amount {
                asset: "native".to_owned(),
                window: "1d".to_owned(),
                max_stroops: 1_000,
            },
        );
        let req_a = fx.mint_request(
            super::super::ledger::DomainBinding::Transaction {
                unsigned_envelope_sha256: unsigned_sha,
                tx_hash,
                source: source.clone(),
                sequence: 403,
                max_time: Some(max_time_s),
            },
            fx.policy(),
            vec![entry],
        );
        let minted_a = fx.store.mint_authorization(&fx.profile, &req_a).unwrap();
        fx.claim(&req_a, &minted_a);
        let submission = super::super::ledger::SubmissionBinding {
            destinations: Default::default(),
            chain_scope: Some(super::super::ChainScope::for_chain(
                stellar_agent_core::profile::caip2::Caip2::Mainnet,
            )),
            fee_bump: None,
            envelope_hash: signed_sha,
            tx_hash,
            source: source.clone(),
            sequence: 403,
            max_time: max_time_s,
            pending_since_ms: NOW,
            submission_ledger: 10,
            submission_anchor: None,
        };
        fx.store
            .consume_authorization(
                &fx.profile,
                minted_a.id,
                &fx.consume_expect(&req_a, &minted_a),
                &super::super::ledger::ConsumptionBinding::Transaction(submission),
            )
            .unwrap();
        fx.rewrite(|wire| {
            wire.version = super::super::store::WIRE_VERSION_APPROVAL_PROVENANCE;
            for auth in &mut wire.authorizations {
                auth.pair_owned = false;
                if let super::super::ledger::DomainBinding::Transaction { max_time, .. } =
                    &mut auth.binding
                {
                    *max_time = None;
                }
            }
            for row in wire.entries.iter_mut().flat_map(|b| &mut b.records) {
                row.unsigned_envelope_sha256 = None;
                row.signed_envelope_sha256 = None;
                row.authorization_id = None;
            }
        });
        let receipts = ReceiptStore::open_at(&receipts_dir, "ops").unwrap();
        assert!(matches!(
            receipts
                .begin_submission_releasing(
                    PairExclusionPolicy::Ordinary,
                    &signed_hex,
                    &tx_hex,
                    &source,
                    403,
                    max_time_s,
                    10,
                    None,
                    &NoUnsigned,
                )
                .unwrap(),
            BeginSubmissionOutcome::Recorded
        ));
        receipts.mark_submitted(&signed_hex).unwrap();

        let after_expiry = max_time_s + 20;
        fx.clock.set(after_expiry * 1_000);
        let primary = endpoint(75, after_expiry).await;
        let oracle = endpoint(75, after_expiry).await;
        let not_found = json!({
            "status": "NOT_FOUND",
            "latestLedger": 75,
            "oldestLedger": 1,
            "latestLedgerCloseTime": after_expiry.to_string(),
            "oldestLedgerCloseTime": "1",
        });
        mount(&primary, "getTransaction", not_found.clone()).await;
        mount(&oracle, "getTransaction", not_found).await;
        let p_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let o_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let writer = crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
        let report = recover_outcomes_committed(
            &fx.store,
            &fx.profile,
            EndpointPair::from_clients(&p_client, Some(&o_client)),
            &writer,
            Some(&tx_hash),
            true,
            RecoverySurface::Dispatch,
            &mut crate::policy_state::CommittedBatch::default(),
        )
        .await
        .unwrap();
        let subj = report.subject.expect("detached subject result");
        assert_eq!(subj.chain_status(), ("UNKNOWN", None));
        assert!(subj.sequence_released);

        let status = OperationStatus::new(&fx.store, &fx.profile);
        assert!(status.pair_released(&source, 403, EnvelopeIdentity::Unsigned(unsigned_sha)));
        assert!(status.pair_released(&source, 403, EnvelopeIdentity::LegacySigned(signed_sha)));

        let req_b = fx.mint_request(
            super::super::ledger::DomainBinding::Transaction {
                unsigned_envelope_sha256: unsigned_b,
                tx_hash: tx_b,
                source: source.clone(),
                sequence: 403,
                max_time: Some(max_time_s + 10),
            },
            fx.policy(),
            vec![],
        );
        assert!(
            fx.store.mint_authorization(&fx.profile, &req_b).is_ok(),
            "timed sequence-only recovery with retained bound must unblock B"
        );

        // Negative: conflicting bounds between consumption and WireRecord fail closed.
        let fx_bad = Fx::new();
        let req_bad = fx_bad.mint_request(
            super::super::ledger::DomainBinding::Transaction {
                unsigned_envelope_sha256: unsigned_sha,
                tx_hash,
                source: source.clone(),
                sequence: 403,
                max_time: Some(max_time_s),
            },
            fx_bad.policy(),
            vec![WindowEntry::new(
                StateKey::new("ops", 1, "native", 86_400),
                NOW,
                50,
                WindowLimit::Amount {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000,
                },
            )],
        );
        let minted_bad = fx_bad
            .store
            .mint_authorization(&fx_bad.profile, &req_bad)
            .unwrap();
        fx_bad.claim(&req_bad, &minted_bad);
        fx_bad
            .store
            .consume_authorization(
                &fx_bad.profile,
                minted_bad.id,
                &fx_bad.consume_expect(&req_bad, &minted_bad),
                &super::super::ledger::ConsumptionBinding::Transaction(
                    super::super::ledger::SubmissionBinding {
                        destinations: Default::default(),
                        chain_scope: Some(super::super::ChainScope::for_chain(
                            stellar_agent_core::profile::caip2::Caip2::Mainnet,
                        )),
                        fee_bump: None,
                        envelope_hash: signed_sha,
                        tx_hash,
                        source: source.clone(),
                        sequence: 403,
                        max_time: max_time_s,
                        pending_since_ms: NOW,
                        submission_ledger: 10,
                        submission_anchor: None,
                    },
                ),
            )
            .unwrap();
        fx_bad.rewrite(|wire| {
            wire.version = super::super::store::WIRE_VERSION_APPROVAL_PROVENANCE;
            for auth in &mut wire.authorizations {
                auth.pair_owned = false;
                if let super::super::ledger::DomainBinding::Transaction { max_time, .. } =
                    &mut auth.binding
                {
                    *max_time = None;
                }
            }
            for row in wire.entries.iter_mut().flat_map(|b| &mut b.records) {
                row.unsigned_envelope_sha256 = None;
                row.signed_envelope_sha256 = None;
                row.authorization_id = None;
                row.max_time = max_time_s + 99;
            }
        });
        let (_, bad_subjects) = OperationStatus::new(&fx_bad.store, &fx_bad.profile)
            .detached_snapshot(Some(&tx_hash))
            .unwrap();
        assert!(
            bad_subjects.is_empty(),
            "conflicting bounds between consumption and WireRecord must not build any detached subject: {bad_subjects:?}"
        );
    }

    /// A pre-v22 (`!pair_owned`) consumed orphan with no window entry row still
    /// emits a `LegacySigned` release tag so its legacy receipt on disk releases
    /// and unblocks a successor on the same `(source, sequence)`.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn legacy_stateless_consumed_orphan_releases_legacy_signed_receipt() {
        use stellar_agent_core::profile::receipt::{
            BeginSubmissionOutcome, EnvelopeIdentity, PairExclusionPolicy, ReceiptStore,
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let max_time_s = NOW / 1_000 + 60;
        let (source, _unsigned_xdr, unsigned_sha, signed_sha, tx_hash, signed_xdr) =
            build_classic_pair([0x65; 32], 405, max_time_s, 100);
        let (_, _, unsigned_b, _, tx_b, _) =
            build_classic_pair([0x65; 32], 405, max_time_s + 10, 101);
        let signed_hex = stellar_agent_core::hex::encode(&signed_sha);
        let tx_hex = stellar_agent_core::hex::encode(&tx_hash);

        let mut fx = Fx::new();
        let receipts_dir = stellar_agent_core::profile::receipt::default_receipts_dir().unwrap();
        fx.store = fx.store.with_receipts_dir(receipts_dir.clone());
        let req_a = fx.mint_request(
            super::super::ledger::DomainBinding::Transaction {
                unsigned_envelope_sha256: unsigned_sha,
                tx_hash,
                source: source.clone(),
                sequence: 405,
                max_time: Some(max_time_s),
            },
            fx.policy(),
            vec![],
        );
        let minted_a = fx.store.mint_authorization(&fx.profile, &req_a).unwrap();
        fx.claim(&req_a, &minted_a);
        let submission = super::super::ledger::SubmissionBinding {
            destinations: Default::default(),
            chain_scope: Some(super::super::ChainScope::for_chain(
                stellar_agent_core::profile::caip2::Caip2::Mainnet,
            )),
            fee_bump: None,
            envelope_hash: signed_sha,
            tx_hash,
            source: source.clone(),
            sequence: 405,
            max_time: max_time_s,
            pending_since_ms: NOW,
            submission_ledger: 10,
            submission_anchor: None,
        };
        fx.store
            .consume_authorization(
                &fx.profile,
                minted_a.id,
                &fx.consume_expect(&req_a, &minted_a),
                &super::super::ledger::ConsumptionBinding::Transaction(submission),
            )
            .unwrap();
        fx.rewrite(|wire| {
            wire.version = super::super::store::WIRE_VERSION_APPROVAL_PROVENANCE;
            wire.entries.clear();
            for auth in &mut wire.authorizations {
                auth.pair_owned = false;
                if let super::super::ledger::DomainBinding::Transaction { max_time, .. } =
                    &mut auth.binding
                {
                    *max_time = None;
                }
            }
        });
        let receipts = ReceiptStore::open_at(&receipts_dir, "ops").unwrap();
        assert!(matches!(
            receipts
                .begin_submission_releasing(
                    PairExclusionPolicy::Ordinary,
                    &signed_hex,
                    &tx_hex,
                    &source,
                    405,
                    max_time_s,
                    10,
                    None,
                    &NoUnsigned,
                )
                .unwrap(),
            BeginSubmissionOutcome::Recorded
        ));
        receipts.mark_submitted(&signed_hex).unwrap();

        let req_b = fx.mint_request(
            super::super::ledger::DomainBinding::Transaction {
                unsigned_envelope_sha256: unsigned_b,
                tx_hash: tx_b,
                source: source.clone(),
                sequence: 405,
                max_time: Some(max_time_s + 10),
            },
            fx.policy(),
            vec![],
        );
        assert!(matches!(
            fx.store.mint_authorization(&fx.profile, &req_b),
            Err(WindowStoreError::DuplicateSequence { tx_hash: blocking }) if blocking == tx_hash
        ));

        fx.clock.set((max_time_s + 6) * 1_000);
        let primary = endpoint(70, max_time_s - 5).await;
        let oracle = endpoint(70, max_time_s - 5).await;
        let agreed = json!({
            "status": "SUCCESS",
            "ledger": 68,
            "createdAt": (max_time_s - 5).to_string(),
            "txHash": tx_hex,
            "envelopeXdr": signed_xdr,
            "resultXdr": result_text(true, 100),
            "latestLedger": 70,
            "oldestLedger": 1,
        });
        mount(&primary, "getTransaction", agreed.clone()).await;
        mount(&oracle, "getTransaction", agreed).await;
        let p_client = StellarRpcClient::new(&primary.uri()).unwrap();
        let o_client = StellarRpcClient::new(&oracle.uri()).unwrap();
        let writer = crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
        let report = recover_outcomes_committed(
            &fx.store,
            &fx.profile,
            EndpointPair::from_clients(&p_client, Some(&o_client)),
            &writer,
            Some(&tx_hash),
            true,
            RecoverySurface::Dispatch,
            &mut crate::policy_state::CommittedBatch::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            report.subject.expect("detached subject").chain_status(),
            ("SUCCESS", Some(68))
        );

        let status = OperationStatus::new(&fx.store, &fx.profile);
        assert!(status.pair_released(&source, 405, EnvelopeIdentity::Unsigned(unsigned_sha)));
        assert!(
            status.pair_released(&source, 405, EnvelopeIdentity::LegacySigned(signed_sha)),
            "pre-v22 stateless consumed orphan must emit LegacySigned release for legacy receipt"
        );
        assert!(
            fx.store.mint_authorization(&fx.profile, &req_b).is_ok(),
            "checked recovery of stateless legacy orphan must release its legacy receipt and unblock B"
        );
    }

    /// Conflicting authorization/consumption/row bounds must never fall through
    /// to row-only detached recovery, record a pair release, or release holds.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn conflicting_authorization_bounds_yield_no_row_only_release() {
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::receipt::{
            BeginSubmissionOutcome, PairExclusionPolicy, ReceiptStore,
        };

        let max_time_s = (NOW / 1_000) + 60;
        let (source, _unsigned_xdr, unsigned_sha, signed_sha, tx_hash, _signed_xdr) =
            build_classic_pair([0x47; 32], 406, max_time_s, 100);
        let (_, _, unsigned_b, _, tx_b, _) =
            build_classic_pair([0x47; 32], 406, max_time_s + 10, 101);
        let signed_hex = stellar_agent_core::hex::encode(&signed_sha);
        let tx_hex = stellar_agent_core::hex::encode(&tx_hash);

        for case in ["row_vs_consumption", "binding_vs_consumption"] {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let mut fx = Fx::new();
            let receipts_dir =
                stellar_agent_core::profile::receipt::default_receipts_dir().unwrap();
            fx.store = fx.store.with_receipts_dir(receipts_dir.clone());
            let req_a = fx.mint_request(
                super::super::ledger::DomainBinding::Transaction {
                    unsigned_envelope_sha256: unsigned_sha,
                    tx_hash,
                    source: source.clone(),
                    sequence: 406,
                    max_time: Some(max_time_s),
                },
                fx.policy(),
                vec![WindowEntry::new(
                    StateKey::new("ops", 1, "native", 86_400),
                    NOW,
                    50,
                    WindowLimit::Amount {
                        asset: "native".to_owned(),
                        window: "1d".to_owned(),
                        max_stroops: 1_000,
                    },
                )],
            );
            let minted_a = fx.store.mint_authorization(&fx.profile, &req_a).unwrap();
            fx.claim(&req_a, &minted_a);
            fx.store
                .consume_authorization(
                    &fx.profile,
                    minted_a.id,
                    &fx.consume_expect(&req_a, &minted_a),
                    &super::super::ledger::ConsumptionBinding::Transaction(
                        super::super::ledger::SubmissionBinding {
                            destinations: Default::default(),
                            chain_scope: Some(super::super::ChainScope::for_chain(
                                stellar_agent_core::profile::caip2::Caip2::Mainnet,
                            )),
                            fee_bump: None,
                            envelope_hash: signed_sha,
                            tx_hash,
                            source: source.clone(),
                            sequence: 406,
                            max_time: max_time_s,
                            pending_since_ms: NOW,
                            submission_ledger: 10,
                            submission_anchor: None,
                        },
                    ),
                )
                .unwrap();

            fx.rewrite(|wire| {
                if case == "row_vs_consumption" {
                    wire.version = super::super::store::WIRE_VERSION_APPROVAL_PROVENANCE;
                    for auth in &mut wire.authorizations {
                        auth.pair_owned = false;
                        if let super::super::ledger::DomainBinding::Transaction {
                            max_time, ..
                        } = &mut auth.binding
                        {
                            *max_time = None;
                        }
                    }
                    for row in wire.entries.iter_mut().flat_map(|b| &mut b.records) {
                        row.unsigned_envelope_sha256 = None;
                        row.signed_envelope_sha256 = None;
                        row.authorization_id = None;
                        row.max_time = max_time_s + 99;
                    }
                } else {
                    for auth in &mut wire.authorizations {
                        if let Some(super::super::ledger::ConsumptionBinding::Transaction(
                            consumed,
                        )) = &mut auth.consumption
                        {
                            consumed.max_time = max_time_s + 99;
                        }
                    }
                    for row in wire.entries.iter_mut().flat_map(|b| &mut b.records) {
                        row.unsigned_envelope_sha256 = None;
                        row.signed_envelope_sha256 = None;
                        row.authorization_id = None;
                        row.max_time = max_time_s + 99;
                    }
                }
            });

            let receipts = ReceiptStore::open_at(&receipts_dir, "ops").unwrap();
            assert!(matches!(
                receipts
                    .begin_submission_releasing(
                        PairExclusionPolicy::Ordinary,
                        &signed_hex,
                        &tx_hex,
                        &source,
                        406,
                        max_time_s,
                        10,
                        None,
                        &NoUnsigned,
                    )
                    .unwrap(),
                BeginSubmissionOutcome::Recorded
            ));
            receipts.mark_submitted(&signed_hex).unwrap();

            // Drive recovery past both bounds with paired sequence evidence so a
            // leaked row-only subject would commit a sequence release.
            let close_after = max_time_s + 150;
            fx.clock.set((close_after + 6) * 1_000);
            let primary = endpoint(80, close_after).await;
            let oracle = endpoint(80, close_after).await;
            let not_found = json!({
                "status": "NOT_FOUND",
                "latestLedger": 80,
                "oldestLedger": 1,
                "latestLedgerCloseTime": close_after.to_string(),
                "oldestLedgerCloseTime": "1",
            });
            mount(&primary, "getTransaction", not_found.clone()).await;
            mount(&oracle, "getTransaction", not_found).await;
            let p_client = StellarRpcClient::new(&primary.uri()).unwrap();
            let o_client = StellarRpcClient::new(&oracle.uri()).unwrap();
            let writer =
                crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
            let _report = recover_outcomes_committed(
                &fx.store,
                &fx.profile,
                EndpointPair::from_clients(&p_client, Some(&o_client)),
                &writer,
                Some(&tx_hash),
                true,
                RecoverySurface::Dispatch,
                &mut crate::policy_state::CommittedBatch::default(),
            )
            .await
            .unwrap();

            let wire_after = fx.store.read_for_inspection(&fx.profile).unwrap().unwrap();
            assert!(
                wire_after.pair_releases.is_empty(),
                "{case}: conflicting bounds must record no pair release: {:?}",
                wire_after.pair_releases
            );
            assert!(
                wire_after.detached_recovery.is_empty(),
                "{case}: conflicting bounds must persist no detached recovery record"
            );
            let (_, subjects) = OperationStatus::new(&fx.store, &fx.profile)
                .detached_snapshot(Some(&tx_hash))
                .unwrap();
            assert!(
                subjects.is_empty(),
                "{case}: conflicting bounds must not rebuild a row-only detached subject: {subjects:?}"
            );
            let holds = fx.store.pending_reservations(&fx.profile).unwrap();
            assert_eq!(holds.len(), 1, "{case}: exposure hold must stay");
            assert_eq!(holds[0].tx_hash, tx_hex, "{case}: hold tx_hash must stay");
            assert!(
                wire_after
                    .entries
                    .iter()
                    .flat_map(|b| &b.records)
                    .any(|r| r.tx_hash == tx_hex && r.amount == 50),
                "{case}: 50-stroop exposure row must remain intact"
            );
            let req_b = fx.mint_request(
                super::super::ledger::DomainBinding::Transaction {
                    unsigned_envelope_sha256: unsigned_b,
                    tx_hash: tx_b,
                    source: source.clone(),
                    sequence: 406,
                    max_time: Some(close_after + 60),
                },
                fx.policy(),
                vec![],
            );
            assert!(
                matches!(
                    fx.store.mint_authorization(&fx.profile, &req_b),
                    Err(WindowStoreError::DuplicateSequence { tx_hash: blocking }) if blocking == tx_hash
                ),
                "{case}: same-pair successor B must remain blocked"
            );
        }
    }
}
