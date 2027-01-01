//! Sends a signed transaction and waits for its result.
//!
//! [`submit_transaction_and_wait`], [`submit_transaction_and_wait_sent_by`] and
//! [`submit_authorized_transaction_and_wait`] share one workflow. It takes
//! signed bytes and no key, so a resend repeats the same bytes and never signs
//! again. The order protects the caller:
//!
//! 1. The endpoint reports which network it serves, on the client that will
//!    send.
//! 2. Each signature must verify for that network. This stops an envelope
//!    signed for one network from reaching another.
//! 3. The recorder, when the caller passes one, stores the submission. A send
//!    whose answer is lost is then still known to the wallet.
//! 4. The envelope is sent and its confirmation polled.
//!
//! An error returned after a send attempt is wrapped in
//! [`WalletError::AfterSignedRequest`]; [`WalletError::inner`] gives the cause.
//! The exception is [`SentByError::Elapsed`], which names the sent transaction
//! itself. The `submission.record_unavailable` refusal of an exposed intent is
//! wrapped too, because its signatures may be in use although nothing was sent.
//! [`Retry-After`](crate::retry#retry-after-upstream-limitation) is not honored.

use std::time::Duration;
use stellar_agent_core::profile::receipt::{OperationDestination, PaymentDestinations};

use serde::{Deserialize, Serialize};
use stellar_agent_core::envelope_decode::{TRANSACTION_ENVELOPE_XDR_FORM, strict_asset_string};
use stellar_agent_core::error::{
    LedgerError, NetworkError, ProtocolError, SubmissionError, WalletError,
};
use stellar_agent_core::observability::redact::redact_strkey_first5_last5;
use stellar_xdr::{
    InnerTransactionResultResult, Operation, OperationBody, OperationResult, OperationResultTr,
    PaymentResult, ReadXdr, TransactionEnvelope, TransactionResult, TransactionResultResult,
};

use crate::checked::authorization::{Authorization, Transaction as TransactionUse};
use crate::checked::consumed::AuthorizationConsumed;
use crate::checked::refusal::AuthorizedPathError;
use crate::checked::{AuthorizationDomain, CheckedConsumer, CheckedPrecondition};
use crate::client::{RpcEndpoint, SendRefusal, StellarRpcClient, rpc_call_error};
use crate::endpoint_identity::SubmitOracle;
use crate::retry::{
    RetryPolicy, StartedByError, is_retryable_poll_error, is_retryable_send_error,
    retry_with_backoff_started_by,
};
use crate::signing::verify_binding::{
    grant_signer_signed, reject_v0_envelope, verify_signature_network_binding,
};
use crate::submission_record::{SubmissionIntent, SubmissionOutcome, SubmissionRecorder};
use crate::transaction_record::TransactionRecord;
use crate::{CheckedChain, Mainnet, Testnet};

pub(crate) use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;

/// The wait between two `getTransaction` polls.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// The wait before a read asks again an endpoint that can be a ledger behind.
pub const RECHECK_INTERVAL: Duration = Duration::from_secs(1);

/// The time the reads before a send may take together, from the start of the
/// first.
///
/// It is separate from the caller's timeout, so a short timeout cannot end a
/// submission before its send. A read that is cut at its end, or fails at or
/// after it, refuses with [`NetworkError::PreSendTimeout`] and nothing is sent.
pub const PRE_SEND_BUDGET: Duration = Duration::from_secs(30);

/// A transaction the endpoint reported as applied. It holds no secret.
///
/// The report is that of one endpoint. A protected outcome is settled only by
/// the checked status recovery.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmissionResult {
    /// The locally computed transaction hash, 64 hex characters.
    pub tx_hash: String,

    /// The ledger the endpoint reported, or zero when it reported none.
    pub ledger: u32,

    /// How the envelope was signed, when the caller knows it.
    pub signer_kind: Option<SubmissionSignerKind>,
}

/// Where the key that signed an envelope lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubmissionSignerKind {
    /// In process memory.
    Software,
    /// In the registered keyring store.
    Keyring,
    /// On a hardware device.
    Hardware,
}

/// Sends a signed envelope and polls until it is confirmed or `timeout` passes.
///
/// `envelope_xdr` is base64 `TransactionEnvelope` XDR. `timeout` starts after
/// the pre-send record and bounds the send and the poll. A confirmation that
/// completes after it is not accepted. The reads before the send run under
/// [`PRE_SEND_BUDGET`].
///
/// # Which network the transaction reaches
///
/// `network_passphrase` is only the caller's claim. [`refuse_mainnet_write`]
/// checks it before any request. The endpoint must then report the same
/// network, and an endpoint that serves mainnet is refused whatever the caller
/// declared.
///
/// # Errors
///
/// Before a send attempt, and with nothing sent:
///
/// - `validation.config_invalid` for a `timeout` that is too large for a
///   deadline.
/// - [`ProtocolError::XdrCodecFailed`] for an envelope that does not decode or
///   is a legacy `TxV0` envelope.
/// - [`NetworkError::MainnetWriteForbidden`] for a mainnet passphrase, URL or
///   endpoint.
/// - [`NetworkError::EndpointNetworkMismatch`] or
///   [`NetworkError::EndpointIdentityUnavailable`] from the endpoint check.
/// - [`NetworkError::PreSendTimeout`] when a read exceeds [`PRE_SEND_BUDGET`].
/// - [`NetworkError::EnvelopeSignedForMainnet`],
///   [`NetworkError::EnvelopeSignatureUnverifiable`] or
///   [`NetworkError::EnvelopeUnsigned`] for signatures not bound to the
///   network.
/// - The refusal of [`SubmissionRecorder::pre_send`].
///
/// After a send attempt, wrapped in [`WalletError::AfterSignedRequest`]:
///
/// - [`SubmissionError::TxMalformed`] when the endpoint refuses the transaction
///   with a failure result.
/// - A [`LedgerError`], [`SubmissionError::SequenceNumberStale`] or
///   [`SubmissionError::FeeBumpInnerRejected`] when it reports a failure on
///   chain.
/// - [`SubmissionError::TxTimeout`] with the local hash when the outcome is
///   unknown: the send got no usable answer, the poll failed, or no confirmation
///   came in time. Reconcile that hash; do not build a new transaction.
/// - [`SubmissionError::HashMismatch`] when the endpoint names another
///   transaction. The outcome is unknown. Reconcile the local hash, not the
///   endpoint's.
pub async fn submit_transaction_and_wait(
    client: &StellarRpcClient,
    envelope_xdr: &str,
    timeout: Duration,
    network_passphrase: &str,
    signer_kind: Option<SubmissionSignerKind>,
    recorder: Option<&dyn SubmissionRecorder>,
) -> Result<SubmissionResult, WalletError> {
    Box::pin(submission_workflow::<OrdinaryChain>(
        client,
        envelope_xdr,
        None,
        timeout,
        network_passphrase,
        signer_kind,
        Admission::Ordinary {
            recorder,
            exposure: None,
        },
    ))
    .await
    .map_err(|error| error.ordinary().into_wallet_error(client, timeout))
}

/// The step of a submission at which its send-by instant passed.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreSendStage {
    /// The probe that asks the endpoint which network it serves.
    EndpointIdentity,
    /// The signer-set read that binds the signatures to that network.
    SignatureBinding,
    /// The moment before a `sendTransaction` attempt, a resend included.
    Send,
}

impl PreSendStage {
    /// A stable label for the stage.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::EndpointIdentity => "send_endpoint_identity",
            Self::SignatureBinding => "send_signature_binding",
            Self::Send => "send_transaction",
        }
    }
}

/// Why [`submit_transaction_and_wait_sent_by`] returned no result.
#[derive(Debug)]
pub enum SentByError {
    /// The send-by instant passed before a `sendTransaction` attempt. No
    /// attempt follows.
    ///
    /// With `sent_tx_hash` the earlier send may have reached the network. Its
    /// record stays for reconciliation. Without it this submission sent
    /// nothing, but signatures of an [`crate::ExposedIntent`] can still be used
    /// elsewhere, so the record of an exposed intent stays as well.
    Elapsed {
        /// The step the instant passed at.
        stage: PreSendStage,
        /// The transaction an earlier attempt sent, whose outcome is unknown.
        sent_tx_hash: Option<String>,
    },
    /// Any other failure, as [`submit_transaction_and_wait`] reports it.
    Failed(WalletError),
}

impl From<WalletError> for SentByError {
    fn from(error: WalletError) -> Self {
        Self::Failed(error)
    }
}

impl SentByError {
    fn into_wallet_error(self, client: &StellarRpcClient, timeout: Duration) -> WalletError {
        match self {
            Self::Elapsed {
                sent_tx_hash: None, ..
            } => send_by_elapsed(&client.url, timeout),
            Self::Elapsed {
                sent_tx_hash: Some(tx_hash),
                ..
            } => WalletError::Submission(SubmissionError::TxTimeout {
                tx_hash,
                seconds: timeout.as_secs(),
            }),
            Self::Failed(error) => error,
        }
    }
}

fn send_by_elapsed(url: &RpcEndpoint, timeout: Duration) -> WalletError {
    WalletError::Network(NetworkError::RpcTimeout {
        url: url.authority(),
        timeout_secs: timeout.as_secs(),
    })
}

/// [`submit_transaction_and_wait`] that starts no send attempt after `send_by`.
///
/// A caller whose signature rests on a deadline passes that deadline. The
/// instant is checked before each attempt, a resend included, and it also ends
/// the reads before the send. An attempt that already started, and the poll,
/// run under `timeout`.
///
/// An `exposure` needs a `recorder`. The final envelope is bound to the
/// admitted intent before the pre-send record. A refusal after that record keeps
/// it, and the charge of the intent stays.
///
/// # Errors
///
/// - [`SentByError::Failed`] with `submission.intent_record_unavailable`, class
///   `missing_recorder`, for an exposure without a recorder. No other step runs
///   before this refusal.
/// - [`SentByError::Elapsed`] when `send_by` passes before an attempt. A signed
///   simulation may already have reached the endpoint.
/// - [`SentByError::Failed`] with an error of [`submit_transaction_and_wait`].
///   With an exposure, `submission.record_unavailable` is wrapped in
///   [`WalletError::AfterSignedRequest`].
#[allow(
    clippy::too_many_arguments,
    reason = "the submission seam carries its exposure and recorder together"
)]
pub async fn submit_transaction_and_wait_sent_by(
    client: &StellarRpcClient,
    envelope_xdr: &str,
    send_by: tokio::time::Instant,
    timeout: Duration,
    network_passphrase: &str,
    signer_kind: Option<SubmissionSignerKind>,
    recorder: Option<&dyn SubmissionRecorder>,
    exposure: Option<&crate::ExposedIntent>,
) -> Result<SubmissionResult, SentByError> {
    Box::pin(submission_workflow::<OrdinaryChain>(
        client,
        envelope_xdr,
        Some(send_by),
        timeout,
        network_passphrase,
        signer_kind,
        Admission::Ordinary { recorder, exposure },
    ))
    .await
    .map_err(WorkflowError::ordinary)
}

pub(crate) const IDENTITY_PROBE_READ: &str = "endpoint identity probe";

pub(crate) const SIGNER_SET_READ: &str = "signer-set read";

/// The common deadline of the reads before one send: [`PRE_SEND_BUDGET`] from
/// the first use, or `send_by` when that comes first.
///
/// No read starts at or after the deadline, and an answer that completes then
/// is not used. A caller outside this module reads the bound through
/// [`Self::deadline`] and applies it itself.
#[derive(Debug)]
pub struct PreSendBudget {
    send_by: Option<tokio::time::Instant>,
    start: BudgetStart,
}

enum ReadCut {
    SendBy,
    Budget,
}

/// Set by the first use, so that work before the first read does not spend the
/// budget.
#[derive(Debug)]
struct BudgetStart(std::sync::OnceLock<tokio::time::Instant>);

impl BudgetStart {
    fn new() -> Self {
        Self(std::sync::OnceLock::new())
    }

    fn budget_end(&self) -> tokio::time::Instant {
        *self.0.get_or_init(tokio::time::Instant::now) + PRE_SEND_BUDGET
    }
}

struct ReadElapsed;

/// Refuses when `step` did not start before `end`, ran past it, or completed at
/// or after it.
async fn run_until<T, F, Fut>(
    end: tokio::time::Instant,
    step: F,
) -> Result<Result<T, WalletError>, ReadElapsed>
where
    F: FnOnce(tokio::time::Instant) -> Fut,
    Fut: std::future::Future<Output = Result<T, WalletError>>,
{
    crate::operational::await_before_deadline(end, step(end))
        .await
        .ok_or(ReadElapsed)
}

impl PreSendBudget {
    /// Creates a budget that has not started yet.
    #[must_use]
    pub fn new(send_by: Option<tokio::time::Instant>) -> Self {
        Self {
            send_by,
            start: BudgetStart::new(),
        }
    }

    /// The instant the reads end at. The first call starts the budget, and a
    /// later one returns the same instant.
    #[must_use]
    pub fn deadline(&self) -> tokio::time::Instant {
        self.end().0
    }

    fn end(&self) -> (tokio::time::Instant, ReadCut) {
        let budget_end = self.start.budget_end();
        match self.send_by {
            Some(send_by) if send_by <= budget_end => (send_by, ReadCut::SendBy),
            _ => (budget_end, ReadCut::Budget),
        }
    }

    /// A read cut at `send_by` is [`SentByError::Elapsed`] at `stage`. A read
    /// cut at the end of the budget names `read`.
    async fn read<T, F, Fut>(
        &self,
        stage: PreSendStage,
        read: &'static str,
        step: F,
    ) -> Result<T, SentByError>
    where
        F: FnOnce(tokio::time::Instant) -> Fut,
        Fut: std::future::Future<Output = Result<T, WalletError>>,
    {
        let (end, cut) = self.end();
        #[cfg(test)]
        let step = |deadline| async move {
            shared_tests::pause_read(stage).await;
            step(deadline).await
        };
        match run_until(end, step).await {
            Ok(answer) => Ok(answer?),
            Err(ReadElapsed) => match cut {
                ReadCut::SendBy => Err(SentByError::Elapsed {
                    stage,
                    sent_tx_hash: None,
                }),
                ReadCut::Budget => Err(SentByError::Failed(pre_send_timeout(read))),
            },
        }
    }
}

/// [`PreSendBudget`] for a submission without a send-by instant.
pub(crate) struct UnboundedPreSendBudget {
    start: BudgetStart,
}

impl UnboundedPreSendBudget {
    pub(crate) fn new() -> Self {
        Self {
            start: BudgetStart::new(),
        }
    }

    pub(crate) async fn read<T, F, Fut>(
        &self,
        read: &'static str,
        step: F,
    ) -> Result<T, WalletError>
    where
        F: FnOnce(tokio::time::Instant) -> Fut,
        Fut: std::future::Future<Output = Result<T, WalletError>>,
    {
        run_until(self.start.budget_end(), step)
            .await
            .unwrap_or_else(|ReadElapsed| Err(pre_send_timeout(read)))
    }
}

fn pre_send_timeout(read: &'static str) -> WalletError {
    WalletError::Network(NetworkError::PreSendTimeout {
        read: read.to_owned(),
        budget_secs: PRE_SEND_BUDGET.as_secs(),
    })
}

/// Arms the send deadline when `pre_send` returns, so neither the reads nor the
/// record spend the caller's timeout.
async fn budgeted_submission<R, T, E, Reads, ReadsFut, SendPhase, SendFut>(
    send_by: Option<tokio::time::Instant>,
    timeout: Duration,
    pre_send: Reads,
    send_phase: SendPhase,
) -> Result<T, E>
where
    E: From<WalletError>,
    Reads: FnOnce(PreSendBudget) -> ReadsFut,
    ReadsFut: std::future::Future<Output = Result<R, E>>,
    SendPhase: FnOnce(R, tokio::time::Instant) -> SendFut,
    SendFut: std::future::Future<Output = Result<T, E>>,
{
    let prepared = pre_send(PreSendBudget::new(send_by)).await?;
    let send_deadline = checked_timeout_deadline(timeout, TIMEOUT_COMPONENT)?;
    send_phase(prepared, send_deadline).await
}

/// The deadline `timeout` after now.
///
/// A caller whose time starts later calls this once before its first effect, so
/// that a refused value changes nothing, and again when the time starts.
///
/// # Errors
///
/// `validation.config_invalid` for `component`, the setting or flag that supplied
/// `timeout`, when no instant can hold the deadline.
pub fn checked_timeout_deadline(
    timeout: Duration,
    component: &'static str,
) -> Result<tokio::time::Instant, WalletError> {
    tokio::time::Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| {
            WalletError::Validation(stellar_agent_core::error::ValidationError::ConfigInvalid {
                component,
                reason: format!(
                    "a timeout of {} seconds cannot be represented as a deadline",
                    timeout.as_secs()
                ),
            })
        })
}

const TIMEOUT_COMPONENT: &str = "timeout";

/// One send-by instant on the monotonic clock and in Unix milliseconds, the
/// form a [`SubmissionIntent`] stores.
#[derive(Clone, Copy)]
struct SendBy {
    at: tokio::time::Instant,
    unix_ms: u64,
}

impl SendBy {
    fn from_instant(at: tokio::time::Instant) -> Result<Self, WalletError> {
        let now_ms = crate::clock::now_ms()?;
        let ahead = at.saturating_duration_since(tokio::time::Instant::now());
        Ok(Self {
            at,
            unix_ms: now_ms.saturating_add(u64::try_from(ahead.as_millis()).unwrap_or(u64::MAX)),
        })
    }
}

/// Reports a submission of an [`crate::ExposedIntent`] that sent nothing as
/// [`SubmissionOutcome::Rejected`].
///
/// [`SubmissionOutcome::NotSent`] lets a recorder release its record. The
/// signatures of an exposed intent can be used without this send, so its record
/// must stay. This also holds for an exposure without a durable intent
/// identity.
struct BoundIntentRecorder<'r>(&'r dyn SubmissionRecorder);

#[async_trait::async_trait]
impl SubmissionRecorder for BoundIntentRecorder<'_> {
    async fn admit_signed_intent(
        &self,
        plan: &crate::SignedIntentPlan,
    ) -> Result<crate::IntentProof, WalletError> {
        self.0.admit_signed_intent(plan).await
    }

    async fn cancel_unexposed(&self, proof: crate::IntentProof) -> Result<(), WalletError> {
        self.0.cancel_unexposed(proof).await
    }

    async fn pre_send_bound(
        &self,
        intent: &SubmissionIntent,
        binding: &crate::IntentBinding<'_>,
    ) -> Result<(), WalletError> {
        self.0.pre_send_bound(intent, binding).await
    }

    async fn pre_send(&self, intent: &SubmissionIntent) -> Result<(), WalletError> {
        self.0.pre_send(intent).await
    }

    async fn pre_send_authorized(
        &self,
        intent: &SubmissionIntent,
        grant: RecorderSubmitGrant,
    ) -> Result<AuthorizationConsumed, WalletError> {
        self.0.pre_send_authorized(intent, grant).await
    }

    async fn outcome(&self, intent: &SubmissionIntent, outcome: &SubmissionOutcome) {
        match outcome {
            SubmissionOutcome::NotSent { code, error } => {
                self.0
                    .outcome(
                        intent,
                        &SubmissionOutcome::Rejected {
                            code: code.clone(),
                            error: error.clone(),
                            sequence_unused: false,
                        },
                    )
                    .await;
            }
            other => self.0.outcome(intent, other).await,
        }
    }
}

fn exposed_recorder<'r>(
    recorder: Option<&'r dyn SubmissionRecorder>,
    exposure: Option<&crate::ExposedIntent>,
) -> Option<BoundIntentRecorder<'r>> {
    recorder
        .filter(|_| exposure.is_some())
        .map(BoundIntentRecorder)
}

/// The local facts that record a refused read for an exposed intent.
struct ExposedReadContext<'a> {
    client: &'a StellarRpcClient,
    envelope: &'a TransactionEnvelope,
    envelope_xdr: &'a str,
    network_passphrase: &'a str,
    send_by: Option<tokio::time::Instant>,
    timeout: Duration,
    recorder: Option<&'a dyn SubmissionRecorder>,
    send_recorder: Option<&'a dyn SubmissionRecorder>,
    exposure: Option<&'a crate::ExposedIntent>,
}

impl ExposedReadContext<'_> {
    /// Records an exposed intent whose submission a read before the send
    /// refused.
    ///
    /// Nothing is recorded when the envelope's hash, source or chain cannot be
    /// derived, or when the recorder refuses the binding. The caller still gets
    /// the read's error.
    async fn retain_failure(&self, error: &SentByError) {
        let (Some(rec), Some(send_rec), Some(exposure)) =
            (self.recorder, self.send_recorder, self.exposure)
        else {
            return;
        };
        let Ok(tx_hash) = compute_local_tx_hash_hex(self.envelope, self.network_passphrase) else {
            return;
        };
        let Ok((source, sequence)) = replay_identity(self.envelope) else {
            return;
        };
        let Ok(chain_scope) =
            crate::policy_state::ChainScope::from_passphrase(self.network_passphrase)
        else {
            return;
        };
        let intent = SubmissionIntent {
            chain_scope,
            envelope_hash: envelope_hash_hex(self.envelope_xdr),
            tx_hash,
            source,
            sequence,
            max_time: crate::idempotent_submit::extract_max_time(self.envelope),
            submission_ledger: exposure.plan().capability().map_or(
                0,
                crate::signing::ledger_witness::LedgerWitnessCapability::lower,
            ),
            submission_anchor: None,
            send_by_ms: self
                .send_by
                .and_then(|at| SendBy::from_instant(at).ok())
                .map(|at| at.unix_ms),
            destinations: payment_destinations(self.envelope),
        };
        if rec
            .pre_send_bound(&intent, &crate::IntentBinding::new(exposure, self.envelope))
            .await
            .is_ok()
        {
            let (code, detail) = match error {
                SentByError::Elapsed { .. } => {
                    let elapsed = send_by_elapsed(&self.client.url, self.timeout);
                    (elapsed.code().to_owned(), elapsed.to_string())
                }
                SentByError::Failed(wallet_err) => {
                    (wallet_err.code().to_owned(), wallet_err.to_string())
                }
            };
            send_rec
                .outcome(
                    &intent,
                    &SubmissionOutcome::NotSent {
                        code,
                        error: detail,
                    },
                )
                .await;
        }
    }
}

/// The authority of a submission. It is separate from the recorder trait
/// because that trait cannot carry the chain parameter.
enum Admission<'a, C: CheckedChain> {
    /// Without a checked grant. The endpoint's own negative answers count.
    Ordinary {
        recorder: Option<&'a dyn SubmissionRecorder>,
        exposure: Option<&'a crate::ExposedIntent>,
    },
    /// Under a checked grant. Only `oracle` can confirm a negative answer.
    Authorized {
        grant: Box<SubmitGrant<C>>,
        consumer: CheckedConsumer,
        oracle: Option<&'a StellarRpcClient>,
        recorder: &'a dyn SubmissionRecorder,
    },
}

/// Fills the chain parameter of an ordinary submission. The workflow reads no
/// fact from it; the endpoint probe decides the network.
type OrdinaryChain = Testnet;

enum WorkflowError {
    Send(SentByError),
    Authorized(AuthorizedPathError),
}

#[cfg(test)]
tokio::task_local! {
    static WORKFLOW_ENTRIES: std::cell::Cell<usize>;
}

impl From<WalletError> for WorkflowError {
    fn from(error: WalletError) -> Self {
        Self::Send(error.into())
    }
}

impl From<SentByError> for WorkflowError {
    fn from(error: SentByError) -> Self {
        Self::Send(error)
    }
}

impl From<AuthorizedPathError> for WorkflowError {
    fn from(error: AuthorizedPathError) -> Self {
        Self::Authorized(error)
    }
}

impl From<crate::checked::CheckedAuthorizationError> for WorkflowError {
    fn from(error: crate::checked::CheckedAuthorizationError) -> Self {
        Self::Authorized(error.into())
    }
}

impl WorkflowError {
    fn ordinary(self) -> SentByError {
        match self {
            Self::Send(error) => error,
            Self::Authorized(error) => error.report("submission_workflow").into(),
        }
    }

    fn authorized(self, client: &StellarRpcClient, timeout: Duration) -> AuthorizedPathError {
        match self {
            Self::Send(error) => authorized_send_by_error(error, client, timeout),
            Self::Authorized(error) => error,
        }
    }
}

/// The one submission path; the module documentation gives the order.
///
/// `_restriction` holds the toolset grant lease until the outcome report
/// completes. Callers box the future, so that its size stays off their stacks.
#[allow(
    clippy::too_many_arguments,
    reason = "the submission seam carries its exposure and recorder together"
)]
async fn submission_workflow<C: CheckedChain>(
    client: &StellarRpcClient,
    envelope_xdr: &str,
    send_by: Option<tokio::time::Instant>,
    timeout: Duration,
    network_passphrase: &str,
    signer_kind: Option<SubmissionSignerKind>,
    admission: Admission<'_, C>,
) -> Result<SubmissionResult, WorkflowError>
where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    #[cfg(test)]
    let _ = WORKFLOW_ENTRIES.try_with(|count| count.set(count.get() + 1));
    let (authorized, recorder, exposure, _restriction, witness, now_ms) = match admission {
        Admission::Ordinary { recorder, exposure } => {
            if exposure.is_some() && recorder.is_none() {
                return Err(crate::signed_intent::unavailable("missing_recorder").into());
            }
            refuse_mainnet_write(network_passphrase, client.url.as_str())
                .map_err(WalletError::Network)?;
            (
                None,
                recorder,
                exposure,
                None,
                FailureWitness::Primary,
                None,
            )
        }
        Admission::Authorized {
            grant,
            consumer,
            oracle,
            recorder,
        } => {
            let (grant, restriction) = (*grant).detach_restriction();
            let SubmitGrant::Tx(authorization) = &grant;
            let now_ms = crate::clock::now_ms()?;
            checked_submit_gate(
                network_passphrase,
                &client.url.authority(),
                client.id(),
                consumer,
                authorization,
                now_ms,
            )?;
            // The scope is read before the consumption takes the grant. A
            // failed binding refuses nothing here; it only means that no oracle
            // answer can count.
            let witness = FailureWitness::Oracle(SubmitOracle::bind(
                oracle,
                authorization.header.oracle_scope.as_ref(),
                &authorization.header.claim.profile,
            ));
            (
                Some((grant, recorder)),
                Some(recorder),
                None,
                restriction,
                witness,
                Some(now_ms),
            )
        }
    };
    checked_timeout_deadline(timeout, TIMEOUT_COMPONENT)?;
    let network_passphrase = if authorized.is_some() {
        C::CHAIN.network_passphrase()
    } else {
        network_passphrase
    };

    // The envelope is untrusted. Bounded limits keep a deeply nested
    // authorization tree from exhausting the stack.
    let envelope = TransactionEnvelope::from_xdr_base64(
        envelope_xdr,
        stellar_agent_xdr_limits::untrusted_decode_limits(envelope_xdr.len()),
    )
    .map_err(|_| {
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!(
                "failed to decode TransactionEnvelope from base64 XDR: \
                 {TRANSACTION_ENVELOPE_XDR_FORM}"
            ),
        })
    })?;

    crate::signing::envelope_signing::refuse_muxed_contract(&envelope)?;
    let authorized_send_by = if let Some(now_ms) = now_ms {
        let unix_ms = authorized_send_by_ms(&envelope)?;
        let ahead_ms = unix_ms.checked_sub(now_ms).filter(|ms| *ms > 0).ok_or(
            AuthorizedPathError::Refused(CheckedPrecondition::DeadlineWithinMargin),
        )?;
        Some(SendBy {
            at: tokio::time::Instant::now()
                .checked_add(Duration::from_millis(ahead_ms))
                .ok_or(AuthorizedPathError::Refused(
                    CheckedPrecondition::DeadlineTooFar,
                ))?,
            unix_ms,
        })
    } else {
        None
    };
    let send_by = authorized_send_by.map(|bound| bound.at).or(send_by);

    // A `TxV0` envelope has no payload to verify a signature against. The
    // refusal here costs no request.
    reject_v0_envelope(&envelope)?;
    if authorized.is_some() && !matches!(envelope, TransactionEnvelope::Tx(_)) {
        return Err(AuthorizedPathError::Refused(CheckedPrecondition::BindingMismatch).into());
    }
    let envelope = &envelope;
    // The checked profile's protections also select the protocol range of the
    // probe.
    let requirements = authorized
        .as_ref()
        .map(|(SubmitGrant::Tx(authorization), _)| {
            authorization.header.claim.profile.protection_requirements()
        });

    let bound = exposed_recorder(recorder, exposure);
    let send_recorder: Option<&dyn SubmissionRecorder> = match &bound {
        Some(bound) => Some(bound),
        None => recorder,
    };
    let read_context = ExposedReadContext {
        client,
        envelope,
        envelope_xdr,
        network_passphrase,
        send_by,
        timeout,
        recorder,
        send_recorder,
        exposure,
    };

    budgeted_submission(
        send_by,
        timeout,
        |budget| async move {
            // The caller's passphrase is only a claim, so the endpoint states
            // its network, on the client that will send.
            if let Err(error) = budget
                .read(
                    PreSendStage::EndpointIdentity,
                    IDENTITY_PROBE_READ,
                    |deadline| async move {
                        match requirements {
                            Some(requirements) => {
                                client.probe_endpoint(requirements, deadline).await
                            }
                            None => client.endpoint_identity(network_passphrase, deadline).await,
                        }
                    },
                )
                .await
            {
                read_context.retain_failure(&error).await;
                return Err(error.into());
            }

            // The ledger of this answer is the endpoint's view just before the
            // send. A later reconciliation compares it with the endpoint's
            // retention.
            let submission_ledger = match budget
                .read(
                    PreSendStage::SignatureBinding,
                    SIGNER_SET_READ,
                    |deadline| {
                        verify_signature_network_binding(
                            client,
                            envelope,
                            network_passphrase,
                            deadline,
                        )
                    },
                )
                .await
            {
                Ok(ledger) => ledger,
                Err(error) => {
                    read_context.retain_failure(&error).await;
                    return Err(error.into());
                }
            };

            // The wallet records and polls the hash of what it signed. It can
            // then tell when the endpoint describes another transaction.
            let tx_hash_hex = compute_local_tx_hash_hex(envelope, network_passphrase)?;
            let local_hash_bytes = tx_hash_bytes(&tx_hash_hex)?;

            if let Some((SubmitGrant::Tx(authorization), _)) = &authorized {
                if !grant_signer_signed(
                    envelope,
                    &authorization.signer_public_key(),
                    network_passphrase,
                )? {
                    return Err(AuthorizedPathError::Refused(
                        CheckedPrecondition::SignerKeyMismatch,
                    )
                    .into());
                }
                authorization.check_tx_hash(&local_hash_bytes)?;
            }
            let (source, sequence) = replay_identity(envelope)?;
            let send_by = match authorized_send_by {
                Some(bound) => Some(bound),
                None => send_by.map(SendBy::from_instant).transpose()?,
            };
            let submission_anchor =
                authorized
                    .as_ref()
                    .and_then(|(SubmitGrant::Tx(authorization), _)| {
                        authorization.header.submission_anchor.clone()
                    });
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::from_passphrase(network_passphrase)
                    .map_err(WalletError::from)?,
                envelope_hash: envelope_hash_hex(envelope_xdr),
                tx_hash: tx_hash_hex,
                source,
                sequence,
                max_time: crate::idempotent_submit::extract_max_time(envelope),
                submission_ledger,
                submission_anchor,
                send_by_ms: send_by.map(|send_by| send_by.unix_ms),
                destinations: payment_destinations(envelope),
            };

            // The record precedes the send, so that a submission whose answer
            // is lost is still known.
            if let Some((grant, rec)) = authorized {
                let SubmitGrant::Tx(authorization) = &grant;
                let authorization_id = authorization.id();
                let proof = rec.pre_send_authorized(&intent, grant.into()).await?;
                if let Err(precondition) = proof_matches(&proof, &intent, authorization_id) {
                    rec.outcome(
                        &intent,
                        &SubmissionOutcome::Rejected {
                            code: WalletError::Network(NetworkError::ProtectedAuthorizationRefused)
                                .code()
                                .to_owned(),
                            error: format!(
                                "the consumption proof does not name this submission ({})",
                                precondition.label()
                            ),
                            sequence_unused: false,
                        },
                    )
                    .await;
                    return Err(AuthorizedPathError::Refused(precondition).into());
                }
            } else if let Some(rec) = recorder {
                if let Some(exposure) = exposure {
                    rec.pre_send_bound(&intent, &crate::IntentBinding::new(exposure, envelope))
                        .await
                        .map_err(|error| match error {
                            // Only this refusal says that nothing was sent.
                            WalletError::Submission(SubmissionError::RecordUnavailable {
                                ..
                            }) => after_signed_material(error, &intent.envelope_hash),
                            other => other,
                        })?;
                } else {
                    rec.pre_send(&intent).await?;
                }
            }
            Ok((intent, local_hash_bytes))
        },
        |(intent, local_hash_bytes), send_deadline| async move {
            send_and_confirm(
                client,
                envelope,
                &intent,
                local_hash_bytes,
                send_by,
                send_deadline,
                timeout,
                send_recorder,
                signer_kind,
                witness,
            )
            .await
            .map_err(WorkflowError::from)
        },
    )
    .await
}

/// The authority a checked submission sends under. The recorder consumes it
/// before the send, so one grant sends one transaction.
#[non_exhaustive]
pub enum SubmitGrant<C: CheckedChain = Mainnet> {
    /// A classic transaction under its transaction authorization.
    Tx(Authorization<C, TransactionUse>),
}

impl<C: CheckedChain> std::fmt::Debug for SubmitGrant<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self::Tx(authorization) = self;
        f.debug_tuple("SubmitGrant::Tx")
            .field(authorization)
            .finish()
    }
}

impl<C: CheckedChain> SubmitGrant<C> {
    /// Takes the toolset restriction out, because the consumption ends the
    /// grant and the lease must last until the outcome report.
    fn detach_restriction(
        self,
    ) -> (
        Self,
        Option<crate::checked::restriction::ToolsetRestriction>,
    ) {
        let Self::Tx(mut authorization) = self;
        let restriction = authorization.payload._restriction.take();
        (Self::Tx(authorization), restriction)
    }
}

/// A grant for mainnet. No value exists in a build without `mainnet-write`.
pub type MainnetSubmitGrant = SubmitGrant<Mainnet>;

/// A checked grant of either chain, in the form the object-safe recorder
/// accepts.
#[non_exhaustive]
#[derive(Debug)]
pub enum RecorderSubmitGrant {
    /// A mainnet grant. No value exists in a build without `mainnet-write`.
    Mainnet(SubmitGrant<Mainnet>),
    /// A protected testnet grant.
    Testnet(SubmitGrant<Testnet>),
}

impl From<SubmitGrant<Mainnet>> for RecorderSubmitGrant {
    fn from(grant: SubmitGrant<Mainnet>) -> Self {
        Self::Mainnet(grant)
    }
}

impl From<SubmitGrant<Testnet>> for RecorderSubmitGrant {
    fn from(grant: SubmitGrant<Testnet>) -> Self {
        Self::Testnet(grant)
    }
}

/// Sends a signed `Tx` envelope under a checked grant and polls until it is
/// confirmed.
///
/// It follows [`submit_transaction_and_wait`] and adds these checks, in order:
///
/// 1. Before any request, `network_passphrase`, `consumer` and `client` must be
///    those the grant binds, and the grant must not have expired. The bound
///    endpoint replaces the URL check of [`refuse_mainnet_write`].
/// 2. The envelope needs a `maxTime`. The send-by instant is `maxTime` less
///    [`PROTECTED_SEND_MARGIN_SECONDS`](crate::checked::resolve::PROTECTED_SEND_MARGIN_SECONDS).
///    No send attempt starts after it, and it also ends the reads before the
///    send.
/// 3. The endpoint must report the grant's chain and a protocol its protections
///    allow.
/// 4. The bound signer must be among the verified signatures, and the hash must
///    be the bound one.
/// 5. [`SubmissionRecorder::pre_send_authorized`] consumes the grant. Its proof
///    must name this envelope, this transaction and this authorization.
///
/// The grant stays used after any later failure.
///
/// # Negative answers
///
/// A primary endpoint that reports a failure for a transaction that applies
/// would erase a real debit from the spending window. Its word alone therefore
/// settles nothing:
///
/// - A `FAILED` confirmation counts only when `oracle` also answers `FAILED`
///   for the same hash, with a failure result, before the send deadline.
///   `oracle` must be the independent host the owner signed into the enablement
///   and must serve the grant's chain. A client for another host or port, or one
///   the provider rules refuse, gets no request. The error is then mapped from
///   the oracle's result.
/// - Without such an answer, and for each refused send, the outcome is unknown.
///   The recorder gets [`SubmissionOutcome::TransportAfterSend`] and the caller
///   [`SubmissionError::TxTimeout`].
///
/// The oracle never sends, and it is not asked about a refused send, because a
/// refused transaction has no record. A primary `SUCCESS` returns without it.
///
/// # Errors
///
/// - [`NetworkError::ProtectedAuthorizationRefused`] when a check above fails
///   or the send-by instant passes before the first attempt. The log names the
///   check.
/// - [`NetworkError::MainnetWriteForbidden`] when the endpoint of a testnet
///   grant serves mainnet.
/// - The refusal of [`SubmissionRecorder::pre_send_authorized`].
/// - The errors of [`submit_transaction_and_wait`], with a negative answer
///   reported as above.
#[allow(
    clippy::too_many_arguments,
    reason = "the inputs of submit_transaction_and_wait plus the oracle, the consuming verb and \
              the grant"
)]
pub async fn submit_authorized_transaction_and_wait<C: CheckedChain>(
    client: &StellarRpcClient,
    oracle: Option<&StellarRpcClient>,
    envelope_xdr: &str,
    timeout: Duration,
    network_passphrase: &str,
    signer_kind: Option<SubmissionSignerKind>,
    recorder: &dyn SubmissionRecorder,
    consumer: CheckedConsumer,
    grant: SubmitGrant<C>,
) -> Result<SubmissionResult, WalletError>
where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    authorized_submission(
        client,
        oracle,
        envelope_xdr,
        timeout,
        network_passphrase,
        signer_kind,
        recorder,
        consumer,
        grant,
    )
    .await
    .map_err(|error| error.report("submit_authorized_transaction_and_wait"))
}

/// [`submit_authorized_transaction_and_wait`] that keeps the broken
/// precondition.
#[allow(
    clippy::too_many_arguments,
    reason = "the inputs of submit_authorized_transaction_and_wait"
)]
pub(crate) async fn authorized_submission<C: CheckedChain>(
    client: &StellarRpcClient,
    oracle: Option<&StellarRpcClient>,
    envelope_xdr: &str,
    timeout: Duration,
    network_passphrase: &str,
    signer_kind: Option<SubmissionSignerKind>,
    recorder: &dyn SubmissionRecorder,
    consumer: CheckedConsumer,
    grant: SubmitGrant<C>,
) -> Result<SubmissionResult, AuthorizedPathError>
where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    Box::pin(submission_workflow(
        client,
        envelope_xdr,
        None,
        timeout,
        network_passphrase,
        signer_kind,
        Admission::Authorized {
            grant: Box::new(grant),
            consumer,
            oracle,
            recorder,
        },
    ))
    .await
    .map_err(|error| error.authorized(client, timeout))
}

/// The last moment for a send attempt of an authorized envelope, in Unix
/// milliseconds.
fn authorized_send_by_ms(envelope: &TransactionEnvelope) -> Result<u64, AuthorizedPathError> {
    let max_time = crate::idempotent_submit::extract_max_time(envelope);
    if max_time == 0 {
        return Err(AuthorizedPathError::Refused(
            CheckedPrecondition::DeadlineMissing,
        ));
    }
    Ok(max_time
        .checked_mul(1000)
        .ok_or(AuthorizedPathError::Refused(
            CheckedPrecondition::DeadlineTooFar,
        ))?
        .saturating_sub(
            crate::checked::resolve::PROTECTED_SEND_MARGIN_SECONDS.saturating_mul(1000),
        ))
}

/// Before the first send, a passed send-by instant is a refusal of the send
/// margin, not a timeout at the endpoint.
fn authorized_send_by_error(
    error: SentByError,
    client: &StellarRpcClient,
    timeout: Duration,
) -> AuthorizedPathError {
    match error {
        SentByError::Elapsed {
            sent_tx_hash: None, ..
        } => AuthorizedPathError::Refused(CheckedPrecondition::DeadlineWithinMargin),
        other => AuthorizedPathError::Wallet(other.into_wallet_error(client, timeout)),
    }
}

/// Whose word makes a negative answer definitive.
#[derive(Clone, Copy)]
enum FailureWitness<'a> {
    /// The endpoint that got the send.
    Primary,
    /// The oracle the owner signed for, as [`SubmitOracle::bind`] checked it.
    /// `Err` says why no oracle answer can count; each negative answer is then an
    /// unknown outcome.
    Oracle(Result<SubmitOracle<'a>, &'static str>),
}

fn checked_submit_gate<C: CheckedChain>(
    network_passphrase: &str,
    authority: &str,
    client_id: u64,
    consumer: CheckedConsumer,
    authorization: &Authorization<C, TransactionUse>,
    now_ms: u64,
) -> Result<(), AuthorizedPathError> {
    let chain = stellar_agent_core::profile::caip2::Caip2::from_passphrase(network_passphrase)
        .ok_or(AuthorizedPathError::Refused(
            CheckedPrecondition::ChainMismatch,
        ))?;
    authorization.check_chain(chain)?;
    authorization.check_consumer(consumer)?;
    authorization.check_not_expired(now_ms)?;
    authorization.check_endpoint(Some((authority, client_id)))?;
    Ok(())
}

/// Requires that the recorder consumed this grant for this envelope.
fn proof_matches(
    proof: &AuthorizationConsumed,
    intent: &SubmissionIntent,
    authorization_id: crate::checked::AuthorizationId,
) -> Result<(), CheckedPrecondition> {
    let envelope_hash =
        tx_hash_bytes(&intent.envelope_hash).map_err(|_| CheckedPrecondition::BindingMismatch)?;
    let tx_hash =
        tx_hash_bytes(&intent.tx_hash).map_err(|_| CheckedPrecondition::BindingMismatch)?;
    let content =
        crate::checked::digest::content_digest(AuthorizationDomain::Transaction, &tx_hash);
    if *proof.envelope_hash() != envelope_hash {
        return Err(CheckedPrecondition::BindingMismatch);
    }
    if *proof.content_digest() != content {
        return Err(CheckedPrecondition::ContentDigest);
    }
    if proof.authorization_id() != authorization_id {
        return Err(CheckedPrecondition::UnknownAuthorization);
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "the facts both submit paths established before the send"
)]
async fn send_and_confirm(
    client: &StellarRpcClient,
    envelope: &TransactionEnvelope,
    intent: &SubmissionIntent,
    local_hash_bytes: [u8; 32],
    send_by: Option<tokio::time::Instant>,
    send_deadline: tokio::time::Instant,
    timeout: Duration,
    recorder: Option<&dyn SubmissionRecorder>,
    signer_kind: Option<SubmissionSignerKind>,
    witness: FailureWitness<'_>,
) -> Result<SubmissionResult, SentByError> {
    let tx_hash = stellar_xdr::Hash(local_hash_bytes);
    let mut sent = false;
    send_and_confirm_through(
        |envelope| {
            sent = true;
            if let Some(slot) = &client.sent_envelope {
                *slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(intent.envelope_hash.clone());
            }
            client.send_transaction_response(envelope)
        },
        || client.get_transaction_record(&tx_hash),
        &client.url,
        SendPhase {
            envelope,
            intent,
            send_by,
            send_deadline,
            timeout,
            recorder,
            signer_kind,
            witness,
        },
    )
    .await
    .map_err(|error| match error {
        // The ordinary entry gives its caller the earlier hash. The authorized
        // entry reports a timeout that names it.
        SentByError::Elapsed { .. } if matches!(witness, FailureWitness::Primary) => error,
        error if sent => SentByError::Failed(after_signed_material(
            error.into_wallet_error(client, timeout),
            &intent.envelope_hash,
        )),
        other => other,
    })
}

/// Wraps a failure that follows signed material of the operation. The message then
/// advises a status check before a retry and never says that nothing was sent.
pub(crate) fn after_signed_material(error: WalletError, envelope_hash: &str) -> WalletError {
    if error.signed_request().is_some() {
        return error;
    }
    mark_signed_material(error, envelope_hash, None)
}

/// Only a confirmed failure supplies the local transaction hash here.
/// Other outcomes can carry their own lookup details.
pub(crate) fn mark_signed_material(
    error: WalletError,
    envelope_hash: &str,
    failed_tx_hash: Option<&str>,
) -> WalletError {
    WalletError::AfterSignedRequest(
        Box::new(error),
        stellar_agent_core::error::SignedRequest {
            ledger: None,
            tx_hash: failed_tx_hash.map(str::to_owned),
            envelope_hash: Some(envelope_hash.to_owned()),
        },
    )
}

struct SendPhase<'a> {
    envelope: &'a TransactionEnvelope,
    intent: &'a SubmissionIntent,
    send_by: Option<tokio::time::Instant>,
    send_deadline: tokio::time::Instant,
    timeout: Duration,
    recorder: Option<&'a dyn SubmissionRecorder>,
    signer_kind: Option<SubmissionSignerKind>,
    witness: FailureWitness<'a>,
}

/// [`send_and_confirm`] with the two requests as parameters.
///
/// [`accepted_hash`](crate::client::accepted_hash) reads the status of each
/// answer. A send that ends with neither an accepted status nor a refusal is an
/// unknown outcome, also when the last answer was `TRY_AGAIN_LATER`.
async fn send_and_confirm_through<'e, S, SF, P, PF>(
    mut send: S,
    poll: P,
    url: &RpcEndpoint,
    phase: SendPhase<'e>,
) -> Result<SubmissionResult, SentByError>
where
    S: FnMut(&'e TransactionEnvelope) -> SF,
    SF: std::future::Future<
            Output = Result<stellar_rpc_client::SendTransactionResponse, stellar_rpc_client::Error>,
        >,
    P: FnMut() -> PF,
    PF: std::future::Future<Output = Result<TransactionRecord, stellar_rpc_client::Error>>,
{
    let SendPhase {
        envelope,
        intent,
        send_by,
        send_deadline,
        timeout,
        recorder,
        signer_kind,
        witness,
    } = phase;
    let retry_policy = RetryPolicy::default();
    let redacted = redact_tx_hash(&intent.tx_hash);
    let fee_bump = matches!(envelope, TransactionEnvelope::TxFeeBump(_));

    let server_tx_hash = retry_with_backoff_started_by(
        &retry_policy,
        send_deadline,
        send_by,
        is_retryable_send_error,
        || {
            let answer = send(envelope);
            async move {
                let answer = answer.await;
                #[cfg(test)]
                shared_tests::send_answered();
                lose_send_answer(match answer {
                    Ok(answer) => crate::client::accepted_hash(answer, fee_bump),
                    Err(error) => Err(error),
                })
            }
        },
    )
    .await;

    let server_tx_hash = match server_tx_hash {
        Ok(Ok(h)) => h,
        Ok(Err(refusal)) => {
            return Err(SentByError::Failed(
                handle_send_failure(
                    recorder,
                    intent,
                    &refusal.error,
                    refusal.sequence_unused,
                    url,
                    timeout.as_secs(),
                    witness,
                )
                .await,
            ));
        }
        Err(StartedByError::StartByPassed { attempts }) => {
            let err = refuse_past_send_by(url, intent, attempts, timeout, recorder, witness).await;
            return Err(err);
        }
        Err(StartedByError::Failed(e)) => {
            return Err(SentByError::Failed(
                handle_send_failure(recorder, intent, &e, false, url, timeout.as_secs(), witness)
                    .await,
            ));
        }
    };

    // The endpoint does not describe the transaction that was sent. What it did
    // with the bytes is unknown, so the record stays under the local hash.
    let server_tx_hash_hex = bytes_to_hex(&server_tx_hash.0);
    if server_tx_hash_hex != intent.tx_hash {
        let err = WalletError::Submission(SubmissionError::HashMismatch {
            local: intent.tx_hash.clone(),
            server: server_tx_hash_hex.clone(),
        });
        if let Some(rec) = recorder {
            rec.outcome(
                intent,
                &SubmissionOutcome::TransportAfterSend {
                    error: format!(
                        "the endpoint reported transaction hash {} for a transaction whose local hash is {}",
                        redact_tx_hash(&server_tx_hash_hex),
                        redacted
                    ),
                },
            )
            .await;
        }
        return Err(SentByError::Failed(err));
    }

    tracing::info!(tx_hash = %redacted, "submit_transaction_and_wait: transaction submitted");

    Ok(poll_for_confirmation(
        poll,
        url,
        send_deadline,
        timeout.as_secs(),
        intent,
        Some(envelope),
        server_tx_hash.0,
        recorder,
        signer_kind,
        witness,
    )
    .await?)
}

/// Reports a send-by instant that passed before a `sendTransaction` attempt.
///
/// Without an earlier attempt the recorder learns that nothing was sent and may
/// release its record; [`BoundIntentRecorder`] prevents that for an exposed
/// intent. After an earlier attempt the outcome is unknown and the record
/// stays. The passed instant stops only this send. It proves nothing about a
/// signature that can be used elsewhere.
async fn refuse_past_send_by(
    url: &RpcEndpoint,
    intent: &SubmissionIntent,
    attempts: u32,
    timeout: Duration,
    recorder: Option<&dyn SubmissionRecorder>,
    witness: FailureWitness<'_>,
) -> SentByError {
    let (outcome, sent_tx_hash) = if attempts == 0 {
        let code = match witness {
            FailureWitness::Primary => send_by_elapsed(url, timeout).code(),
            FailureWitness::Oracle(_) => {
                WalletError::Network(NetworkError::ProtectedAuthorizationRefused).code()
            }
        };
        (
            SubmissionOutcome::NotSent {
                code: code.to_owned(),
                error: "the send-by deadline passed before sendTransaction".to_owned(),
            },
            None,
        )
    } else {
        (
            SubmissionOutcome::TransportAfterSend {
                error: "the send-by deadline passed before a resend; the answer to the earlier send is unknown".to_owned(),
            },
            Some(intent.tx_hash.clone()),
        )
    };
    if let Some(rec) = recorder {
        rec.outcome(intent, &outcome).await;
    }
    SentByError::Elapsed {
        stage: PreSendStage::Send,
        sent_tx_hash,
    }
}

#[cfg(feature = "test-hooks")]
thread_local! {
    /// The accepted sends on this thread whose answer is still to be lost.
    static LOST_SEND_ANSWERS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Discards the endpoint's answer to the next `count` accepted sends on the
/// calling thread and reports a transport timeout in its place, so the resend
/// of the same envelope after a lost answer is reachable from a test.
///
/// No endpoint answer makes the RPC client report a retryable send error: it
/// reports every failed request as a submission failure. The toggle stands in
/// for a transport that lost the answer after the endpoint took the bytes;
/// the retry that follows it is the production one.
///
/// A test sets it on a current-thread runtime, where its own submission
/// sends. The count is per thread, so tests running in parallel do not
/// disturb each other.
///
/// Only compiled when the `test-hooks` Cargo feature is enabled. Never include
/// `test-hooks` in production or release builds.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub fn lose_send_answers_on_this_thread(count: usize) {
    LOST_SEND_ANSWERS.with(|lost| lost.set(count));
}

/// Observes confirmation boundaries on the current test thread.
#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub mod confirmation_trace {
    use std::{
        cell::RefCell,
        future::{Future, poll_fn},
        task::{Poll, Waker},
    };
    use tokio::time::Instant;

    /// The pause between two polls, for a test that moves the clock to its end.
    pub const POLL_INTERVAL: std::time::Duration = super::POLL_INTERVAL;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Branch {
        BeforeRequest,
        CutInFlight,
        AnswerAtOrAfterDeadline,
    }
    #[derive(Clone, Debug, Default)]
    pub struct Snapshot {
        pub armed: Option<Instant>,
        pub requests: usize,
        pub sleeps: Vec<(Instant, Instant)>,
        pub decided: Option<(Instant, Branch)>,
        pub answer_held: bool,
    }
    #[derive(Default)]
    struct Trace {
        snapshot: Snapshot,
        hold: bool,
        waker: Option<Waker>,
    }
    thread_local! { static TRACE: RefCell<Trace> = RefCell::new(Trace::default()); }
    pub fn reset() {
        TRACE.with(|t| *t.borrow_mut() = Trace::default());
    }
    pub fn snapshot() -> Snapshot {
        TRACE.with(|t| t.borrow().snapshot.clone())
    }
    pub(super) fn arm(deadline: Instant) {
        TRACE.with(|t| t.borrow_mut().snapshot.armed = Some(deadline));
    }
    pub(super) fn request() {
        TRACE.with(|t| t.borrow_mut().snapshot.requests += 1);
    }
    pub(super) fn sleep(at: Instant, until: Instant) {
        TRACE.with(|t| t.borrow_mut().snapshot.sleeps.push((at, until)));
    }
    pub(super) fn decide(branch: Branch) {
        TRACE.with(|t| t.borrow_mut().snapshot.decided = Some((Instant::now(), branch)));
    }
    pub struct Release;
    impl Release {
        pub fn release(self) {
            let waker = TRACE.with(|t| {
                let mut t = t.borrow_mut();
                t.hold = false;
                t.waker.take()
            });
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }
    pub fn hold_answers() -> Release {
        TRACE.with(|t| t.borrow_mut().hold = true);
        Release
    }
    pub(super) async fn answer<F: Future>(answer: F) -> F::Output {
        let result = answer.await;
        poll_fn(|cx| {
            TRACE.with(|t| {
                let mut t = t.borrow_mut();
                if t.hold {
                    t.snapshot.answer_held = true;
                    t.waker = Some(cx.waker().clone());
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
        })
        .await;
        result
    }
}

#[allow(
    clippy::result_large_err,
    reason = "passes the RPC client's own send result through to its retry classification"
)]
fn lose_send_answer(
    answer: Result<Result<stellar_xdr::Hash, SendRefusal>, stellar_rpc_client::Error>,
) -> Result<Result<stellar_xdr::Hash, SendRefusal>, stellar_rpc_client::Error> {
    #[cfg(feature = "test-hooks")]
    if matches!(answer, Ok(Ok(_)))
        && LOST_SEND_ANSWERS.with(|lost| match lost.get().checked_sub(1) {
            Some(left) => {
                lost.set(left);
                true
            }
            None => false,
        })
    {
        return Err(stellar_rpc_client::Error::TransactionSubmissionTimeout);
    }
    answer
}

/// Polls `getTransaction` until an answer settles the transaction or
/// `send_deadline` passes, and awaits the recorder.
///
/// The deadline bounds the requests and the sleeps. The outcome report may
/// finish after it, because a cut report would lose the outcome. A failed
/// request counts as `NOT_FOUND`, so a rate limit does not end the poll. The
/// result XDR is decoded only for a `FAILED` answer, so an answer whose meta
/// the wallet cannot decode still confirms.
///
/// Keep in sync with the poll loop in `idempotent_submit.rs`: a change to the
/// deadline or to the retryable errors here is needed there too.
#[allow(
    clippy::too_many_arguments,
    reason = "the poll seam plus the facts the record settles against"
)]
async fn poll_for_confirmation<P, F>(
    mut poll: P,
    url: &RpcEndpoint,
    send_deadline: tokio::time::Instant,
    timeout_secs: u64,
    intent: &SubmissionIntent,
    envelope: Option<&TransactionEnvelope>,
    tx_hash: [u8; 32],
    recorder: Option<&dyn SubmissionRecorder>,
    signer_kind: Option<SubmissionSignerKind>,
    witness: FailureWitness<'_>,
) -> Result<SubmissionResult, WalletError>
where
    P: FnMut() -> F,
    F: std::future::Future<Output = Result<TransactionRecord, stellar_rpc_client::Error>>,
{
    #[cfg(any(test, feature = "test-helpers"))]
    confirmation_trace::arm(send_deadline);
    let redacted = redact_tx_hash(&intent.tx_hash);
    loop {
        if tokio::time::Instant::now() >= send_deadline {
            #[cfg(any(test, feature = "test-helpers"))]
            confirmation_trace::decide(confirmation_trace::Branch::BeforeRequest);
            return Err(record_timeout(recorder, intent, timeout_secs).await);
        }
        // A request the endpoint holds open is cut at the deadline rather than
        // left to the transport's own 60 s bound.
        #[cfg(any(test, feature = "test-helpers"))]
        confirmation_trace::request();
        #[cfg(any(test, feature = "test-helpers"))]
        let mut poll = || confirmation_trace::answer(poll());
        let Ok(poll_result) = tokio::time::timeout_at(send_deadline, poll()).await else {
            #[cfg(any(test, feature = "test-helpers"))]
            confirmation_trace::decide(confirmation_trace::Branch::CutInFlight);
            return Err(record_timeout(recorder, intent, timeout_secs).await);
        };
        // Tokio polls a request before its deadline timer, so an answer can
        // complete after the deadline.
        if tokio::time::Instant::now() >= send_deadline {
            #[cfg(any(test, feature = "test-helpers"))]
            confirmation_trace::decide(confirmation_trace::Branch::AnswerAtOrAfterDeadline);
            return Err(record_timeout(recorder, intent, timeout_secs).await);
        }

        let record = match poll_result {
            Ok(r) => r,
            Err(ref e) if is_retryable_poll_error(e) => {
                // The scrub also bounds the text, which limits what a hostile
                // endpoint can log.
                let url_authority = url.authority();
                tracing::debug!(
                    tx_hash = %redacted,
                    rpc_url = %url_authority,
                    error = %url.scrub_display(e),
                    "submit_transaction_and_wait: transient getTransaction error \
                     (treating as NOT_FOUND, continuing poll)"
                );
                sleep_before_next_poll(POLL_INTERVAL, send_deadline).await;
                continue;
            }
            Err(e) => {
                let reason = format!(
                    "the confirmation poll could not reach the endpoint: {}",
                    url.scrub_display(&e)
                );
                return Err(outcome_unknown(recorder, intent, reason, timeout_secs).await);
            }
        };

        match record.status() {
            "SUCCESS" => {
                let ledger = record.ledger();
                tracing::info!(
                    tx_hash = %redacted,
                    ledger,
                    "submit_transaction_and_wait: primary endpoint reported SUCCESS; a protected outcome requires checked status recovery"
                );
                if let Some(rec) = recorder {
                    rec.outcome(
                        intent,
                        &SubmissionOutcome::Success {
                            ledger,
                            created_at: record.created_at(),
                        },
                    )
                    .await;
                }
                return Ok(SubmissionResult {
                    tx_hash: intent.tx_hash.clone(),
                    ledger: ledger.unwrap_or(0),
                    signer_kind,
                });
            }

            "FAILED" => {
                return Err(settle_failed_answer(
                    &record,
                    envelope,
                    tx_hash,
                    witness,
                    send_deadline,
                    timeout_secs,
                    intent,
                    recorder,
                )
                .await);
            }

            "NOT_FOUND" => {}

            other => {
                let reason = format!(
                    "the endpoint reported an unexpected transaction status: {}",
                    url.scrub(other)
                );
                return Err(outcome_unknown(recorder, intent, reason, timeout_secs).await);
            }
        }

        sleep_before_next_poll(POLL_INTERVAL, send_deadline).await;
    }
}

/// Reports a `FAILED` confirmation and builds the caller's error.
///
/// Under [`FailureWitness::Oracle`] the failure and its code come from the
/// oracle's result, also when the primary named another one. Without a usable
/// oracle answer the outcome is unknown.
#[allow(
    clippy::too_many_arguments,
    reason = "the answer, its witness and the facts the record settles against"
)]
async fn settle_failed_answer(
    record: &TransactionRecord,
    envelope: Option<&TransactionEnvelope>,
    tx_hash: [u8; 32],
    witness: FailureWitness<'_>,
    send_deadline: tokio::time::Instant,
    timeout_secs: u64,
    intent: &SubmissionIntent,
    recorder: Option<&dyn SubmissionRecorder>,
) -> WalletError {
    let redacted = redact_tx_hash(&intent.tx_hash);
    let confirmed = match witness {
        FailureWitness::Primary => Ok(map_failed_record(record, envelope)),
        FailureWitness::Oracle(Err(unbound)) => Err(unbound.to_owned()),
        FailureWitness::Oracle(Ok(oracle)) => oracle
            .transaction(&stellar_xdr::Hash(tx_hash), send_deadline)
            .await
            .and_then(|oracle_record| usable_oracle_failure(&oracle_record, &tx_hash))
            .map(|result| map_failed_result(Some(&result), envelope)),
    };
    let err = match confirmed {
        Ok(err) => err,
        Err(unconfirmed) => {
            let reason = format!(
                "the endpoint reported the transaction FAILED and the oracle did not confirm it: \
                 {unconfirmed}"
            );
            return outcome_unknown(recorder, intent, reason, timeout_secs).await;
        }
    };
    tracing::warn!(
        tx_hash = %redacted,
        error = %err,
        "submit_transaction_and_wait: transaction failed on-chain"
    );
    if let Some(rec) = recorder {
        rec.outcome(
            intent,
            &SubmissionOutcome::OnChainFailed {
                code: err.code().to_owned(),
            },
        )
        .await;
    }
    mark_signed_material(err, &intent.envelope_hash, Some(&intent.tx_hash))
}

/// Runs the submit path's oracle verifier against `oracle` for the
/// transaction `tx_hash` under `requirements`, strictly before `deadline`:
/// the identity probe, the one transaction lookup, and the record rules of
/// [`usable_oracle_failure`]. Returns the code the oracle's failure maps to,
/// or why its answer confirms nothing.
///
/// The verifier runs without a grant, so no signed-host scope applies. The
/// Testnet acceptance target reaches the production verifier through this
/// entry. Only compiled when the `test-hooks` Cargo feature is enabled. Never
/// include `test-hooks` in production or release builds.
///
/// # Errors
///
/// Why the oracle confirms nothing, as non-secret text.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub async fn confirm_oracle_failure_for_test(
    oracle: &StellarRpcClient,
    requirements: stellar_agent_core::profile::ProtectionRequirements,
    tx_hash: [u8; 32],
    deadline: tokio::time::Instant,
) -> Result<&'static str, String> {
    SubmitOracle::unscoped_for_test(oracle, requirements)
        .transaction(&stellar_xdr::Hash(tx_hash), deadline)
        .await
        .and_then(|record| usable_oracle_failure(&record, &tx_hash))
        .map(|result| map_failed_result(Some(&result), None).code())
}

/// The failure result of an oracle answer, when that answer can confirm that
/// the transaction `hash` failed.
///
/// The hash is compared as bytes, so its letter case does not matter. The error
/// says why the answer confirms nothing, and quotes no text of the oracle.
fn usable_oracle_failure(
    record: &TransactionRecord,
    hash: &[u8; 32],
) -> Result<TransactionResult, String> {
    let named = record
        .tx_hash()
        .ok_or("the oracle's FAILED answer names no transaction hash")?;
    let named = stellar_agent_core::hex::decode_hex32(named)
        .map_err(|_| "the oracle's FAILED answer names a malformed transaction hash")?;
    if named != *hash {
        return Err("the oracle's FAILED answer names another transaction".to_owned());
    }
    let result = record
        .result()
        .map_err(|_| "the oracle's FAILED answer carries an undecodable result")?
        .ok_or("the oracle's FAILED answer carries no result")?;
    if is_success_result(&result.result) {
        return Err("the oracle's FAILED answer carries a success result".to_owned());
    }
    Ok(result)
}

pub(crate) const fn is_success_result(result: &TransactionResultResult) -> bool {
    matches!(
        result,
        TransactionResultResult::TxSuccess(_) | TransactionResultResult::TxFeeBumpInnerSuccess(_)
    )
}

/// Sleeps for `interval`, or until `deadline` when that comes first.
///
/// The caller checks the deadline before its next request.
pub async fn sleep_before_next_poll(interval: Duration, deadline: tokio::time::Instant) {
    let until = deadline.min(tokio::time::Instant::now() + interval);
    #[cfg(any(test, feature = "test-helpers"))]
    confirmation_trace::sleep(tokio::time::Instant::now(), until);
    tokio::time::sleep_until(until).await;
}

/// The transaction was accepted and may still apply. The caller reconciles the
/// hash and must not build a new transaction.
async fn record_timeout(
    recorder: Option<&dyn SubmissionRecorder>,
    intent: &SubmissionIntent,
    seconds: u64,
) -> WalletError {
    if let Some(rec) = recorder {
        rec.outcome(
            intent,
            &SubmissionOutcome::Timeout {
                tx_hash: intent.tx_hash.clone(),
            },
        )
        .await;
    }
    WalletError::Submission(SubmissionError::TxTimeout {
        tx_hash: intent.tx_hash.clone(),
        seconds,
    })
}

/// Reports a sent transaction whose outcome is unknown and builds the caller's
/// error.
///
/// The caller gets the timeout with the local hash, with or without a recorder,
/// because it must settle that hash before it pays again. The error has no field
/// for the cause, so the log carries it. `reason` must hold only scrubbed text of
/// the endpoint.
async fn outcome_unknown(
    recorder: Option<&dyn SubmissionRecorder>,
    intent: &SubmissionIntent,
    reason: String,
    timeout_secs: u64,
) -> WalletError {
    tracing::warn!(
        tx_hash = %redact_tx_hash(&intent.tx_hash),
        %reason,
        "submit_transaction_and_wait: the outcome of the sent transaction is unknown"
    );
    if let Some(rec) = recorder {
        rec.outcome(
            intent,
            &SubmissionOutcome::TransportAfterSend { error: reason },
        )
        .await;
    }
    WalletError::Submission(SubmissionError::TxTimeout {
        tx_hash: intent.tx_hash.clone(),
        seconds: timeout_secs,
    })
}

/// Reports a send that returned no transaction hash and builds the caller's
/// error.
///
/// An endpoint's refusal is definitive only for an ordinary submission. Any
/// other failure is an unknown outcome, because a refused connection cannot be
/// told from a lost answer. This includes an HTTP 401 or 403 answer: a credential
/// error would hide the hash.
async fn handle_send_failure(
    recorder: Option<&dyn SubmissionRecorder>,
    intent: &SubmissionIntent,
    error: &stellar_rpc_client::Error,
    sequence_unused: bool,
    url: &RpcEndpoint,
    timeout_secs: u64,
    witness: FailureWitness<'_>,
) -> WalletError {
    let reason = if is_definitive_send_refusal(error) {
        let refusal = map_send_error(error, url, timeout_secs);
        if !matches!(witness, FailureWitness::Oracle(_)) {
            if let Some(rec) = recorder {
                rec.outcome(
                    intent,
                    &SubmissionOutcome::Rejected {
                        code: refusal.code().to_owned(),
                        error: url.scrub_display(error),
                        sequence_unused,
                    },
                )
                .await;
            }
            return refusal;
        }
        format!(
            "the endpoint refused the send with {}, which no independent answer confirms: {}",
            refusal.code(),
            url.scrub_display(error)
        )
    } else {
        format!(
            "the send did not complete and the endpoint's answer is unknown: {}",
            url.scrub_display(error)
        )
    };
    outcome_unknown(recorder, intent, reason, timeout_secs).await
}

pub(crate) fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// The text that [`StellarRpcClient::send_transaction_response`] puts before a
/// send failure without an answer.
///
/// The same error variant also carries an endpoint's refusal, with its result as
/// text. Only this marker tells the two apart.
const SEND_NO_RESPONSE_MARKER: &str = "No status yet:";

/// Whether the endpoint itself refused the transaction.
///
/// [`StellarRpcClient::send_transaction_response`] writes the marker of a lost
/// answer, and [`accepted_hash`](crate::client::accepted_hash) the text of a
/// refusal. The marker must be the same there and here. Otherwise each lost
/// answer reads as a refusal, and the caller sees a refusal code for a transaction
/// that can still apply. Two tests in
/// `tests/network/submission_record_integration.rs` pin both forms:
/// `a_transport_failure_after_the_record_returns_the_timeout_shape` and
/// `a_refused_send_retains_the_reservation_and_sequence`.
fn is_definitive_send_refusal(error: &stellar_rpc_client::Error) -> bool {
    match error {
        stellar_rpc_client::Error::TransactionSubmissionFailed(detail) => {
            !detail.contains(SEND_NO_RESPONSE_MARKER)
        }
        _ => false,
    }
}

/// Computes the transaction hash the network uses, without a request.
///
/// It hashes the network ID and the transaction, as signing does. For a fee
/// bump it is the hash of the outer transaction.
///
/// # Errors
///
/// [`ProtocolError::XdrCodecFailed`] for a legacy `TxV0` envelope or a payload
/// that does not encode.
pub fn compute_local_tx_hash_hex(
    envelope: &TransactionEnvelope,
    network_passphrase: &str,
) -> Result<String, WalletError> {
    use sha2::{Digest as _, Sha256};
    use stellar_xdr::{
        Hash, Limits, TransactionSignaturePayload, TransactionSignaturePayloadTaggedTransaction,
        WriteXdr,
    };

    let tagged_transaction = match envelope {
        TransactionEnvelope::Tx(v1) => {
            TransactionSignaturePayloadTaggedTransaction::Tx(v1.tx.clone())
        }
        TransactionEnvelope::TxFeeBump(fb) => {
            TransactionSignaturePayloadTaggedTransaction::TxFeeBump(fb.tx.clone())
        }
        TransactionEnvelope::TxV0(_) => {
            return Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: "a legacy TxV0 envelope has no tagged-transaction form and cannot be \
                         hashed or signed"
                    .to_owned(),
            }));
        }
    };

    let payload = TransactionSignaturePayload {
        network_id: Hash(Sha256::digest(network_passphrase.as_bytes()).into()),
        tagged_transaction,
    };
    let payload_bytes = payload.to_xdr(Limits::none()).map_err(|e| {
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!("failed to encode TransactionSignaturePayload: {e}"),
        })
    })?;

    Ok(bytes_to_hex(&Sha256::digest(&payload_bytes)))
}

/// The account and sequence whose reuse the network refuses.
///
/// A fee bump uses those of its inner transaction, because the fee source
/// consumes no sequence. A muxed source gives its G account, which owns the
/// sequence.
pub(crate) fn replay_identity(
    envelope: &TransactionEnvelope,
) -> Result<(String, i64), WalletError> {
    let tx = match envelope {
        TransactionEnvelope::Tx(v1) => &v1.tx,
        TransactionEnvelope::TxFeeBump(fb) => {
            let stellar_xdr::FeeBumpTransactionInnerTx::Tx(inner) = &fb.tx.inner_tx;
            &inner.tx
        }
        TransactionEnvelope::TxV0(_) => {
            return Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: "a legacy TxV0 envelope is refused before the replay identity is read"
                    .to_owned(),
            }));
        }
    };

    let key = match &tx.source_account {
        stellar_xdr::MuxedAccount::Ed25519(uint256) => uint256.0,
        stellar_xdr::MuxedAccount::MuxedEd25519(med) => med.ed25519.0,
    };

    Ok((
        format!("{}", stellar_strkey::ed25519::PublicKey(key)),
        tx.seq_num.0,
    ))
}

#[cfg(test)]
#[path = "submit_destination_tests.rs"]
pub(crate) mod destination_tests;

/// The operations of the envelope. A fee bump gives those of its inner
/// transaction. A legacy envelope gives none, because the wallet never sends one.
pub(crate) fn envelope_operations(envelope: &TransactionEnvelope) -> &[Operation] {
    match envelope {
        TransactionEnvelope::Tx(v1) => &v1.tx.operations,
        TransactionEnvelope::TxFeeBump(fb) => {
            let stellar_xdr::FeeBumpTransactionInnerTx::Tx(inner) = &fb.tx.inner_tx;
            &inner.tx.operations
        }
        TransactionEnvelope::TxV0(_) => &[],
    }
}

/// The destination of each payment operation with its index.
#[must_use]
pub(crate) fn payment_operation_destinations(
    envelope: &TransactionEnvelope,
) -> Vec<OperationDestination> {
    envelope_operations(envelope)
        .iter()
        .enumerate()
        .filter_map(|(index, operation)| {
            let destination = match &operation.body {
                stellar_xdr::OperationBody::Payment(op) => &op.destination,
                stellar_xdr::OperationBody::PathPaymentStrictReceive(op) => &op.destination,
                stellar_xdr::OperationBody::PathPaymentStrictSend(op) => &op.destination,
                _ => return None,
            };
            Some(OperationDestination {
                operation: u32::try_from(index).ok()?,
                destination: destination.to_string(),
            })
        })
        .collect()
}

/// The destinations a receipt stores, or `None` when no destination is an M
/// address.
#[must_use]
pub(crate) fn payment_destinations(envelope: &TransactionEnvelope) -> PaymentDestinations {
    let entries = payment_operation_destinations(envelope);
    if !entries
        .iter()
        .any(|entry| entry.destination.starts_with('M'))
    {
        return PaymentDestinations::None;
    }
    if let Some(first) = entries.first()
        && entries
            .iter()
            .all(|entry| entry.destination == first.destination)
    {
        return PaymentDestinations::Single(first.destination.clone());
    }
    PaymentDestinations::PerOperation(entries)
}

/// The SHA-256 of the base64 text, which keys receipts and window reservations.
///
/// It is not the transaction hash; [`compute_local_tx_hash_hex`] gives that.
/// The text is hashed as it is, so surrounding whitespace changes the key.
#[must_use]
pub fn envelope_hash_hex(envelope_xdr: &str) -> String {
    use sha2::{Digest as _, Sha256};
    bytes_to_hex(&Sha256::digest(envelope_xdr.as_bytes()))
}

fn tx_hash_bytes(hex: &str) -> Result<[u8; 32], WalletError> {
    stellar_agent_core::hex::decode_hex32(hex).map_err(|e| {
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!("computed transaction hash is not 32 hex-encoded bytes: {e}"),
        })
    })
}

/// Finds the known mainnet names in the host, because a path or a query names no
/// network. A URL without a readable host is searched as a whole.
///
/// It is only a second guard; the endpoint probe decides the network.
fn is_mainnet_url(url: &str) -> bool {
    let parsed = url::Url::parse(url).ok();
    let lower = parsed
        .as_ref()
        .and_then(url::Url::host_str)
        .unwrap_or(url)
        .to_lowercase();
    lower.contains("mainnet.stellar")
        || lower.contains("horizon.stellar.org")
        || lower.contains("pubnet")
}

/// Refuses a write that declares mainnet or aims at a known mainnet URL. It
/// sends no request.
///
/// The URL check catches a mainnet endpoint under another network's passphrase.
/// It looks for `mainnet.stellar`, `horizon.stellar.org` or `pubnet` in the
/// host, in either letter case, and in the whole URL when no host can be read.
/// Passing it does not show which network an endpoint serves;
/// [`submit_transaction_and_wait`] asks the endpoint.
///
/// # Errors
///
/// [`NetworkError::MainnetWriteForbidden`] when either check matches.
pub fn refuse_mainnet_write(network_passphrase: &str, rpc_url: &str) -> Result<(), NetworkError> {
    if network_passphrase == MAINNET_PASSPHRASE {
        return Err(NetworkError::MainnetWriteForbidden);
    }
    if is_mainnet_url(rpc_url) {
        return Err(NetworkError::MainnetWriteForbidden);
    }
    Ok(())
}

/// Shortens a transaction hash to its first and last eight characters for a
/// log. A text of at most 16 characters stays as it is.
pub fn redact_tx_hash(hash: &str) -> String {
    let chars: Vec<char> = hash.chars().collect();
    if chars.len() > 16 {
        let prefix: String = chars[..8].iter().collect();
        let suffix: String = chars[chars.len() - 8..].iter().collect();
        format!("{prefix}...{suffix}")
    } else {
        hash.to_owned()
    }
}

/// Maps a failed send. The text can come from the server, so it is scrubbed.
fn map_send_error(
    e: &stellar_rpc_client::Error,
    url: &RpcEndpoint,
    timeout_secs: u64,
) -> WalletError {
    match e {
        stellar_rpc_client::Error::TransactionSubmissionFailed(msg) => {
            WalletError::Submission(SubmissionError::TxMalformed {
                detail: url.scrub(msg),
            })
        }
        other => map_rpc_error_generic(other, url, timeout_secs),
    }
}

/// Maps a failed request. The text can come from the server, so it is scrubbed.
fn map_rpc_error_generic(
    e: &stellar_rpc_client::Error,
    url: &RpcEndpoint,
    timeout_secs: u64,
) -> WalletError {
    use stellar_rpc_client::Error as RpcErr;
    match e {
        RpcErr::TransactionSubmissionTimeout => WalletError::Network(NetworkError::RpcTimeout {
            url: url.authority(),
            timeout_secs,
        }),
        RpcErr::Xdr(_) => WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: url.scrub_display(e),
        }),
        _ => WalletError::Network(rpc_call_error(url, "", e)),
    }
}

/// Maps an endpoint's own `FAILED` answer to its error.
///
/// An undecodable result still reports a failure on chain, with the code
/// `ledger.op_failed`. The returned error and a receipt's failure code both
/// come from this mapping, so they agree.
pub(crate) fn map_failed_record(
    record: &TransactionRecord,
    envelope: Option<&TransactionEnvelope>,
) -> WalletError {
    match record.result() {
        Ok(result) => map_failed_result(result.as_ref(), envelope),
        Err(e) => WalletError::Ledger(LedgerError::OpFailed {
            op: "unknown".to_owned(),
            result_code: format!("undecodable result XDR: {e}"),
        }),
    }
}

/// Maps the result of a failed transaction to its error.
///
/// A failed transaction can hold successful results before the operation that
/// failed it, so the first failed operation is reported. An inner failure of a
/// fee bump gives only the name of its code and a shortened hash.
///
/// `envelope` is the one that the wallet sent, never one of an answer. A result
/// can omit the operation name, so the operation at the same index supplies
/// it. A payment there can also supply the account and asset. Inside a fee bump,
/// the envelope supplies the operation name and any underfunded payment asset.
pub(crate) fn map_failed_result(
    result: Option<&TransactionResult>,
    envelope: Option<&TransactionEnvelope>,
) -> WalletError {
    let Some(result) = result else {
        return WalletError::Ledger(LedgerError::OpFailed {
            op: "unknown".to_owned(),
            result_code: "unknown (no result XDR)".to_owned(),
        });
    };

    match &result.result {
        TransactionResultResult::TxSuccess(_ops) => {
            // A success result contradicts the `FAILED` status.
            WalletError::Ledger(LedgerError::OpFailed {
                op: "unknown".to_owned(),
                result_code: "FAILED_with_TxSuccess_result (unexpected)".to_owned(),
            })
        }
        // Callers match the code `submission.sequence_number_stale`.
        TransactionResultResult::TxBadSeq => {
            WalletError::Submission(SubmissionError::SequenceNumberStale)
        }
        TransactionResultResult::TxFailed(ops) => {
            if let Some((index, failed_op)) = ops
                .iter()
                .enumerate()
                .find(|(_, op)| !operation_succeeded(op))
            {
                let operation =
                    envelope.and_then(|envelope| envelope_operations(envelope).get(index));
                map_operation_result(failed_op, envelope, operation)
            } else {
                WalletError::Ledger(LedgerError::OpFailed {
                    op: "unknown".to_owned(),
                    result_code: if ops.is_empty() {
                        "TxFailed (no op results)"
                    } else {
                        "TxFailed (no failed op result)"
                    }
                    .to_owned(),
                })
            }
        }
        TransactionResultResult::TxFeeBumpInnerFailed(pair) => {
            let inner_result_code = inner_result_code_name(&pair.result.result);
            let inner_tx_hash_redacted = redact_tx_hash(&bytes_to_hex(&pair.transaction_hash.0));
            WalletError::Submission(SubmissionError::FeeBumpInnerRejected {
                inner_result_code,
                inner_tx_hash_redacted,
            })
        }
        TransactionResultResult::TxFeeBumpInnerSuccess(_pair) => {
            WalletError::Ledger(LedgerError::OpFailed {
                op: "fee_bump".to_owned(),
                result_code: "FAILED_with_TxFeeBumpInnerSuccess_result (unexpected)".to_owned(),
            })
        }
        other => WalletError::Ledger(LedgerError::OpFailed {
            op: "unknown".to_owned(),
            result_code: format!("{other:?}"),
        }),
    }
}

/// The name of an inner result code.
///
/// Operation results can hold account IDs and amounts, so an error names only
/// the code. Callers match on these names in
/// [`SubmissionError::FeeBumpInnerRejected`]; a changed name breaks them.
fn inner_result_code_name(result: &InnerTransactionResultResult) -> String {
    match result {
        InnerTransactionResultResult::TxSuccess(_) => "TxSuccess",
        InnerTransactionResultResult::TxFailed(_) => "TxFailed",
        InnerTransactionResultResult::TxTooEarly => "TxTooEarly",
        InnerTransactionResultResult::TxTooLate => "TxTooLate",
        InnerTransactionResultResult::TxMissingOperation => "TxMissingOperation",
        InnerTransactionResultResult::TxBadSeq => "TxBadSeq",
        InnerTransactionResultResult::TxBadAuth => "TxBadAuth",
        InnerTransactionResultResult::TxInsufficientBalance => "TxInsufficientBalance",
        InnerTransactionResultResult::TxNoAccount => "TxNoAccount",
        InnerTransactionResultResult::TxInsufficientFee => "TxInsufficientFee",
        InnerTransactionResultResult::TxBadAuthExtra => "TxBadAuthExtra",
        InnerTransactionResultResult::TxInternalError => "TxInternalError",
        InnerTransactionResultResult::TxNotSupported => "TxNotSupported",
        InnerTransactionResultResult::TxBadSponsorship => "TxBadSponsorship",
        InnerTransactionResultResult::TxBadMinSeqAgeOrGap => "TxBadMinSeqAgeOrGap",
        InnerTransactionResultResult::TxMalformed => "TxMalformed",
        InnerTransactionResultResult::TxSorobanInvalid => "TxSorobanInvalid",
        InnerTransactionResultResult::TxFrozenKeyAccessed => "TxFrozenKeyAccessed",
    }
    .to_owned()
}

/// The protocol gives each operation type the result code zero for success.
fn operation_succeeded(op: &OperationResult) -> bool {
    let OperationResult::OpInner(result) = op else {
        return false;
    };
    let code = match result {
        OperationResultTr::CreateAccount(r) => i32::from(r.discriminant()),
        OperationResultTr::Payment(r) => i32::from(r.discriminant()),
        OperationResultTr::PathPaymentStrictReceive(r) => i32::from(r.discriminant()),
        OperationResultTr::ManageSellOffer(r) => i32::from(r.discriminant()),
        OperationResultTr::CreatePassiveSellOffer(r) => i32::from(r.discriminant()),
        OperationResultTr::SetOptions(r) => i32::from(r.discriminant()),
        OperationResultTr::ChangeTrust(r) => i32::from(r.discriminant()),
        OperationResultTr::AllowTrust(r) => i32::from(r.discriminant()),
        OperationResultTr::AccountMerge(r) => i32::from(r.discriminant()),
        OperationResultTr::Inflation(r) => i32::from(r.discriminant()),
        OperationResultTr::ManageData(r) => i32::from(r.discriminant()),
        OperationResultTr::BumpSequence(r) => i32::from(r.discriminant()),
        OperationResultTr::ManageBuyOffer(r) => i32::from(r.discriminant()),
        OperationResultTr::PathPaymentStrictSend(r) => i32::from(r.discriminant()),
        OperationResultTr::CreateClaimableBalance(r) => i32::from(r.discriminant()),
        OperationResultTr::ClaimClaimableBalance(r) => i32::from(r.discriminant()),
        OperationResultTr::BeginSponsoringFutureReserves(r) => i32::from(r.discriminant()),
        OperationResultTr::EndSponsoringFutureReserves(r) => i32::from(r.discriminant()),
        OperationResultTr::RevokeSponsorship(r) => i32::from(r.discriminant()),
        OperationResultTr::Clawback(r) => i32::from(r.discriminant()),
        OperationResultTr::ClawbackClaimableBalance(r) => i32::from(r.discriminant()),
        OperationResultTr::SetTrustLineFlags(r) => i32::from(r.discriminant()),
        OperationResultTr::LiquidityPoolDeposit(r) => i32::from(r.discriminant()),
        OperationResultTr::LiquidityPoolWithdraw(r) => i32::from(r.discriminant()),
        OperationResultTr::InvokeHostFunction(r) => i32::from(r.discriminant()),
        OperationResultTr::ExtendFootprintTtl(r) => i32::from(r.discriminant()),
        OperationResultTr::RestoreFootprint(r) => i32::from(r.discriminant()),
    };
    code == 0
}

/// Stands in an error for a value that the sent envelope does not give, or for an
/// asset with an invalid code.
const UNKNOWN_PAYMENT_FIELD: &str = "unknown";

/// The destination, source, and asset of the failed payment, with addresses in
/// short form. `None` for a fee bump, a legacy envelope, and any other operation.
fn failed_payment_names(
    envelope: Option<&TransactionEnvelope>,
    operation: Option<&Operation>,
) -> Option<(String, String, String)> {
    use crate::operation_entry::muxed_strkey;

    let TransactionEnvelope::Tx(v1) = envelope? else {
        return None;
    };
    let operation = operation?;
    let OperationBody::Payment(payment) = &operation.body else {
        return None;
    };
    let source = operation
        .source_account
        .as_ref()
        .unwrap_or(&v1.tx.source_account);
    let asset =
        strict_asset_string(&payment.asset).unwrap_or_else(|_| UNKNOWN_PAYMENT_FIELD.to_owned());
    let asset = match asset.split_once(':') {
        Some((code, issuer)) => format!("{code}:{}", redact_strkey_first5_last5(issuer)),
        None => asset,
    };
    Some((
        redact_strkey_first5_last5(&muxed_strkey(&payment.destination)),
        redact_strkey_first5_last5(&muxed_strkey(source)),
        asset,
    ))
}

fn map_operation_result(
    op: &OperationResult,
    envelope: Option<&TransactionEnvelope>,
    operation: Option<&Operation>,
) -> WalletError {
    match op {
        OperationResult::OpInner(OperationResultTr::Payment(payment_result)) => {
            match payment_result {
                PaymentResult::Underfunded => {
                    let asset = match operation.map(|operation| &operation.body) {
                        Some(OperationBody::Payment(payment)) => {
                            strict_asset_string(&payment.asset).ok()
                        }
                        _ => None,
                    };
                    WalletError::Ledger(LedgerError::PaymentUnderfunded { asset })
                }
                PaymentResult::NoTrust | PaymentResult::SrcNoTrust => {
                    let (destination, source, asset) = failed_payment_names(envelope, operation)
                        .unwrap_or_else(|| {
                            (
                                "destination".into(),
                                "source".into(),
                                UNKNOWN_PAYMENT_FIELD.into(),
                            )
                        });
                    let account = if matches!(payment_result, PaymentResult::SrcNoTrust) {
                        source
                    } else {
                        destination
                    };
                    WalletError::Ledger(LedgerError::TrustlineMissing { asset, account })
                }
                PaymentResult::NoDestination => {
                    let destination = failed_payment_names(envelope, operation).map_or_else(
                        || UNKNOWN_PAYMENT_FIELD.to_owned(),
                        |(destination, _, _)| destination,
                    );
                    WalletError::Ledger(LedgerError::DestinationInvalid { destination })
                }
                other => WalletError::Ledger(LedgerError::OpFailed {
                    op: "Payment".to_owned(),
                    result_code: format!("{other:?}"),
                }),
            }
        }
        OperationResult::OpInner(OperationResultTr::ChangeTrust(
            stellar_xdr::ChangeTrustResult::InvalidLimit,
        )) => WalletError::Ledger(LedgerError::TrustlineLimitInvalid),
        other => {
            let name = match other {
                OperationResult::OpInner(result) => result.name(),
                _ => operation.map_or("unknown", |sent| sent.body.name()),
            };
            let result_code = match other {
                OperationResult::OpBadAuth => "op_bad_auth".to_owned(),
                OperationResult::OpNoAccount => "op_no_account".to_owned(),
                _ => format!("{other:?}"),
            };
            WalletError::Ledger(LedgerError::OpFailed {
                op: name.to_owned(),
                result_code,
            })
        }
    }
}

#[cfg(test)]
mod failed_operation_names {
    use super::destination_tests::*;
    use super::failed_result_tests::{payment as result, tx_failed_of};
    use super::{PaymentResult, TransactionEnvelope, redact_strkey_first5_last5 as short};

    fn assert_names(
        envelope: Option<&TransactionEnvelope>,
        index: usize,
        names: Option<(&str, &str, &str)>,
    ) {
        let error = |failure| {
            let mut results = vec![result(PaymentResult::Success); index];
            results.push(result(failure));
            tx_failed_of(results, envelope).to_string()
        };
        let (destination, source, asset) = names.unwrap_or(("destination", "source", "unknown"));
        for (failure, account) in [
            (PaymentResult::NoTrust, destination),
            (PaymentResult::SrcNoTrust, source),
        ] {
            assert_eq!(
                error(failure),
                format!("account '{account}' is missing a trustline for asset '{asset}'")
            );
        }
        let destination = names.map_or("unknown", |(destination, _, _)| destination);
        assert_eq!(
            error(PaymentResult::NoDestination),
            format!("destination '{destination}' is not a valid destination for this operation")
        );
    }

    fn transaction_source() -> String {
        short(&stellar_strkey::ed25519::PublicKey(TRANSACTION_SOURCE).to_string())
    }

    #[test]
    fn the_second_payment_names_its_destination_transaction_source_and_short_issuer() {
        let envelope = envelope_for_destinations(vec![
            payment(&muxed_destination(1)),
            issued_payment(*b"USDC"),
        ]);
        let issuer = stellar_strkey::ed25519::PublicKey(ISSUER).to_string();
        assert_names(
            Some(&envelope),
            1,
            Some((
                &short(&plain_destination()),
                &transaction_source(),
                &format!("USDC:{}", short(&issuer)),
            )),
        );
    }

    #[test]
    fn a_native_payment_names_the_muxed_destination_and_operation_source() {
        let destination = muxed_destination(1);
        let source = muxed_destination(2);
        let mut operation = payment(&destination);
        operation.source_account = Some(payment_account(&source));
        let envelope = envelope_for_destinations(vec![operation]);
        assert_names(
            Some(&envelope),
            0,
            Some((&short(&destination), &short(&source), "XLM")),
        );
    }

    #[test]
    fn a_control_character_leaves_only_the_asset_unknown() {
        let envelope = envelope_for_destinations(vec![issued_payment(*b"US\nC")]);
        assert_names(
            Some(&envelope),
            0,
            Some((
                &short(&plain_destination()),
                &transaction_source(),
                "unknown",
            )),
        );
    }

    #[test]
    fn without_a_matching_v1_payment_the_names_are_placeholders() {
        let inner = envelope_for_destinations(vec![issued_payment(*b"USDC")]);
        for envelope in [
            None,
            Some(fee_bump(inner.clone())),
            Some(legacy(inner)),
            Some(envelope_for_destinations(vec![])),
            Some(envelope_for_destinations(vec![nonpayment()])),
        ] {
            assert_names(envelope.as_ref(), 0, None);
        }
    }
}

#[cfg(test)]
mod failed_result_tests {
    #![allow(
        clippy::unwrap_used,
        reason = "test-only; unwrap on fixed fixtures is idiomatic in unit tests"
    )]

    use stellar_xdr::{ChangeTrustResult, CreateAccountResult, TransactionResultExt, VecM};

    use super::destination_tests::{
        ISSUER, envelope_for_destinations, fee_bump, issued_payment, plain_destination,
    };
    use super::*;

    pub(super) fn payment(result: PaymentResult) -> OperationResult {
        OperationResult::OpInner(OperationResultTr::Payment(result))
    }

    /// The error a `TxFailed` result with `ops` maps to.
    fn tx_failed(ops: Vec<OperationResult>) -> WalletError {
        tx_failed_of(ops, None)
    }

    pub(super) fn tx_failed_of(
        ops: Vec<OperationResult>,
        envelope: Option<&TransactionEnvelope>,
    ) -> WalletError {
        let ops: VecM<OperationResult> = ops.try_into().unwrap();
        map_failed_result(
            Some(&TransactionResult {
                fee_charged: 100,
                result: TransactionResultResult::TxFailed(ops),
                ext: TransactionResultExt::V0,
            }),
            envelope,
        )
    }

    /// An underfunded payment names the asset of the operation at the failed
    /// index, under one code.
    #[test]
    fn an_underfunded_payment_names_the_asset_of_its_operation() {
        let issuer = stellar_strkey::ed25519::PublicKey(ISSUER);
        let usdc = issued_payment(*b"USDC");
        let xlm = destination_tests::payment(&plain_destination());
        let first = vec![payment(PaymentResult::Underfunded)];
        let second = vec![
            payment(PaymentResult::Success),
            payment(PaymentResult::Underfunded),
        ];
        let of_usdc = format!("insufficient balance of USDC:{issuer}");
        let issued = envelope_for_destinations(vec![usdc.clone()]);
        for (results, envelope, text) in [
            (&first, fee_bump(issued.clone()), of_usdc.as_str()),
            (&first, issued, of_usdc.as_str()),
            (
                &first,
                envelope_for_destinations(vec![xlm.clone()]),
                "insufficient balance of XLM",
            ),
            (
                &second,
                envelope_for_destinations(vec![xlm, usdc]),
                of_usdc.as_str(),
            ),
            (
                &first,
                envelope_for_destinations(vec![]),
                "insufficient balance of the payment's asset",
            ),
        ] {
            let error = tx_failed_of(results.clone(), Some(&envelope));
            assert_eq!(error.code(), "ledger.insufficient_balance");
            assert_eq!(error.to_string(), text);
        }
    }

    #[test]
    fn a_payment_failing_after_successful_payments_sets_the_code() {
        let second = tx_failed(vec![
            payment(PaymentResult::Success),
            payment(PaymentResult::Underfunded),
        ]);
        assert_eq!(second.code(), "ledger.insufficient_balance");

        let third = tx_failed(vec![
            payment(PaymentResult::Success),
            payment(PaymentResult::Success),
            payment(PaymentResult::Underfunded),
        ]);
        assert_eq!(third.code(), "ledger.insufficient_balance");
    }

    #[test]
    fn successful_operations_of_other_types_are_skipped_and_the_first_failure_wins() {
        let after_change_trust = tx_failed(vec![
            OperationResult::OpInner(OperationResultTr::ChangeTrust(ChangeTrustResult::Success)),
            payment(PaymentResult::NoTrust),
        ]);
        assert_eq!(after_change_trust.code(), "ledger.trustline_missing");

        let two_failures = tx_failed(vec![
            OperationResult::OpInner(OperationResultTr::CreateAccount(
                CreateAccountResult::Success,
            )),
            payment(PaymentResult::NoTrust),
            payment(PaymentResult::Underfunded),
        ]);
        assert_eq!(two_failures.code(), "ledger.trustline_missing");
    }

    #[test]
    fn failed_operation_uses_the_result_then_the_sent_body() {
        let sent = envelope_for_destinations(vec![issued_payment(*b"USDC")]);
        let change = |result| OperationResult::OpInner(OperationResultTr::ChangeTrust(result));
        let invalid = tx_failed(vec![change(ChangeTrustResult::InvalidLimit)]);
        assert_eq!(invalid.code(), "ledger.trustline_limit_invalid");
        assert_eq!(
            invalid.message(),
            stellar_agent_test_support::rejected_value::INVALID_TRUSTLINE_LIMIT
        );

        for (result, envelope, name, code) in [
            (
                change(ChangeTrustResult::NoIssuer),
                Some(&sent),
                "ChangeTrust",
                "OpInner(ChangeTrust(NoIssuer))",
            ),
            (
                OperationResult::OpBadAuth,
                Some(&sent),
                "Payment",
                "op_bad_auth",
            ),
            (OperationResult::OpBadAuth, None, "unknown", "op_bad_auth"),
            (
                OperationResult::OpNoAccount,
                Some(&sent),
                "Payment",
                "op_no_account",
            ),
        ] {
            let error = tx_failed_of(vec![result], envelope);
            assert_eq!(error.code(), "ledger.op_failed");
            assert_eq!(
                error.message(),
                format!("operation '{name}' failed with result code '{code}'")
            );
        }
    }

    #[test]
    fn without_a_failed_operation_the_failure_is_generic() {
        for ops in [
            vec![],
            vec![
                payment(PaymentResult::Success),
                OperationResult::OpInner(OperationResultTr::ChangeTrust(
                    ChangeTrustResult::Success,
                )),
            ],
        ] {
            let error = tx_failed(ops.clone());
            assert!(
                matches!(
                    &error,
                    WalletError::Ledger(LedgerError::OpFailed { op, .. }) if op == "unknown"
                ),
                "{ops:?}: {error:?}"
            );
        }
    }
}

#[cfg(test)]
#[path = "submit_shared_tests.rs"]
mod shared_tests;

#[cfg(test)]
#[path = "submit_lease_tests.rs"]
pub(crate) mod lease_tests;

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics and unwraps are acceptable in unit tests"
    )]

    use super::*;
    use crate::poll_test_support::{answer, assert_answer_wins_at_deadline};
    use crate::redact::rpc_error_fixtures::{
        ENDPOINT, ENDPOINT_AUTHORITY, ERROR_OBJECTS, assert_scrubbed, call_client_error,
        call_error, xdr_error,
    };

    /// Each submission entry future boxes the workflow future so its stack frame stays bounded.
    #[test]
    #[serial_test::serial(keyring, clock)]
    #[serial_test::serial]
    fn submission_entry_futures_box_the_workflow() {
        use crate::checked::authorization::tests::typed_header::{
            inputs, transaction_authorization,
        };

        const MAX_OVERHEAD: usize = 1_024;
        let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
        let recorder = Outcomes::default();

        inputs(|context, store, request, minted, audit, present| {
            let submit_fut = submit_transaction_and_wait(
                &client,
                "",
                Duration::from_secs(1),
                "Test SDF Network ; September 2015",
                None,
                None,
            );
            let submit_size = std::mem::size_of_val(&submit_fut);
            assert!(
                submit_size <= MAX_OVERHEAD,
                "submit_transaction_and_wait future is {submit_size} bytes, exceeding {MAX_OVERHEAD}"
            );
            drop(submit_fut);

            let sent_by_fut = submit_transaction_and_wait_sent_by(
                &client,
                "",
                tokio::time::Instant::from_std(std::time::Instant::now()),
                Duration::from_secs(1),
                "Test SDF Network ; September 2015",
                None,
                None,
                None,
            );
            let sent_by_size = std::mem::size_of_val(&sent_by_fut);
            assert!(
                sent_by_size <= MAX_OVERHEAD,
                "submit_transaction_and_wait_sent_by future is {sent_by_size} bytes, exceeding {MAX_OVERHEAD}"
            );
            drop(sent_by_fut);

            let grant = SubmitGrant::Tx(transaction_authorization(
                context, store, request, minted, audit, present,
            ));
            let grant_size = std::mem::size_of_val(&grant);
            let authorized_bound = grant_size + MAX_OVERHEAD;
            let authorized_fut = authorized_submission(
                &client,
                None,
                "",
                Duration::from_secs(1),
                "Test SDF Network ; September 2015",
                None,
                &recorder,
                CheckedConsumer::CliPay,
                grant,
            );
            let authorized_size = std::mem::size_of_val(&authorized_fut);
            assert!(
                authorized_size <= authorized_bound,
                "authorized_submission future is {authorized_size} bytes, exceeding {authorized_bound} (grant {grant_size} + {MAX_OVERHEAD})"
            );
            drop(authorized_fut);
        });
    }

    #[tokio::test]
    #[serial_test::serial(keyring, clock)]
    #[serial_test::serial]
    async fn entry_refuses_unrepresentable_timeout_before_recording() {
        super::shared_tests::authorized_timeout_refuses_before_recording().await;
    }

    #[tokio::test]
    async fn ordinary_timeout_overflow_refuses_before_decode() {
        let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
        let error = submit_transaction_and_wait(
            &client,
            "~",
            Duration::from_secs(u64::MAX),
            "Test SDF Network ; September 2015",
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, WalletError::Validation(stellar_agent_core::error::ValidationError::ConfigInvalid {
            component: "timeout", ref reason,
        }) if *reason == format!("a timeout of {} seconds cannot be represented as a deadline", u64::MAX))
        );
    }

    #[test]
    fn authorized_deadline_milliseconds_do_not_saturate() {
        use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;
        let margin = crate::checked::resolve::PROTECTED_SEND_MARGIN_SECONDS;
        for seconds in [u64::MAX, u64::MAX / 1000 + 1] {
            let signed = SignedTestEnvelope::builder([7; 32])
                .time_bounds(0, seconds)
                .build();
            let envelope = TransactionEnvelope::from_xdr_base64(
                signed.envelope_xdr(),
                stellar_agent_xdr_limits::untrusted_decode_limits(signed.envelope_xdr().len()),
            )
            .unwrap();
            assert!(matches!(
                authorized_send_by_ms(&envelope),
                Err(AuthorizedPathError::Refused(
                    CheckedPrecondition::DeadlineTooFar
                ))
            ));
        }
        for (seconds, expected) in [
            (0, None),
            (1, Some(0)),
            (margin, Some(0)),
            (margin + 1, Some(1000)),
            (u64::MAX / 1000, Some((u64::MAX / 1000 - margin) * 1000)),
        ] {
            let signed = SignedTestEnvelope::builder([7; 32])
                .time_bounds(0, seconds)
                .build();
            let envelope = TransactionEnvelope::from_xdr_base64(
                signed.envelope_xdr(),
                stellar_agent_xdr_limits::untrusted_decode_limits(signed.envelope_xdr().len()),
            )
            .unwrap();
            match expected {
                Some(ms) => assert_eq!(authorized_send_by_ms(&envelope).unwrap(), ms),
                None => assert!(matches!(
                    authorized_send_by_ms(&envelope),
                    Err(AuthorizedPathError::Refused(
                        CheckedPrecondition::DeadlineMissing
                    ))
                )),
            }
        }
    }

    /// An envelope that fails to decode is refused by its accepted form, with
    /// no decoder diagnostic, for malformed base64 and for malformed XDR.
    #[tokio::test]
    async fn undecodable_envelope_reports_the_accepted_form() {
        use base64::Engine as _;
        let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
        let xdr = base64::engine::general_purpose::STANDARD.encode([0xAA_u8; 64]);
        for envelope in ["~", xdr.as_str()] {
            let error = submit_transaction_and_wait(
                &client,
                envelope,
                Duration::from_secs(1),
                "Test SDF Network ; September 2015",
                None,
                None,
            )
            .await
            .unwrap_err();
            assert_eq!(error.code(), "protocol.xdr_codec_failed");
            let text = error.to_string();
            assert_eq!(
                text,
                "XDR codec operation failed: failed to decode TransactionEnvelope from base64 \
                 XDR: must be base64-encoded TransactionEnvelope XDR"
            );
            assert!(!format!("{error:?}").contains("Invalid symbol"));
        }
    }

    #[tokio::test]
    async fn muxed_contract_submit_refuses_before_network() {
        let endpoint = format!("http://{}:9", std::net::Ipv4Addr::LOCALHOST);
        let client = StellarRpcClient::new(&endpoint).unwrap();
        let encoded = stellar_agent_test_support::xdr_fixtures::muxed_contract_envelope();
        let error = submit_transaction_and_wait(
            &client,
            &encoded,
            Duration::from_secs(1),
            "Test SDF Network ; September 2015",
            None,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "protocol.xdr_codec_failed");
        assert!(
            error
                .to_string()
                .ends_with("a muxed contract address (W) is not accepted on this path")
        );
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn muxed_contract_authorized_submit_refuses_without_recording() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::checked::{CheckedConsumer, test_support::AuthorizedSubmissionFixture};
        let f = AuthorizedSubmissionFixture::new("muxed", 1_800_000_000_000);
        let endpoint = format!("http://{}:9", std::net::Ipv4Addr::LOCALHOST);
        let client = StellarRpcClient::new(&endpoint).unwrap();
        let (id, grant) = f.grant(&f.envelope(1, 1_800_000_120), &client, None, "nonce");
        let before = std::fs::read(f.window_store_path()).unwrap();
        let recorder = f.recorder(None, f.writer());
        let result = submit_authorized_transaction_and_wait(
            &client,
            None,
            &stellar_agent_test_support::xdr_fixtures::muxed_contract_envelope(),
            Duration::from_secs(1),
            "Public Global Stellar Network ; September 2015",
            None,
            &recorder,
            CheckedConsumer::CliPay,
            grant,
        )
        .await;
        assert_eq!(result.unwrap_err().code(), "protocol.xdr_codec_failed");
        assert!(f.is_open(id));
        assert_eq!(std::fs::read(f.window_store_path()).unwrap(), before);
    }

    /// The send step's failure message, in the form the RPC client renders a
    /// JSON-RPC error object it got instead of a status, keeps its own wording
    /// and only the echoed host and port.
    #[test]
    fn map_send_error_scrubs_a_submission_failure_message() {
        for (case, raw) in ERROR_OBJECTS {
            let msg = format!("No status yet:\n {:#?}", call_client_error(raw));
            let e = stellar_rpc_client::Error::TransactionSubmissionFailed(msg);
            match map_send_error(&e, &RpcEndpoint::plain(ENDPOINT), 30) {
                WalletError::Submission(SubmissionError::TxMalformed { detail }) => {
                    assert!(
                        detail.starts_with(&format!("\"{SEND_NO_RESPONSE_MARKER} ")),
                        "{case}: the detail quotes the message without a prefix: {detail}"
                    );
                    assert_scrubbed(case, &detail);
                }
                other => panic!("{case}: expected TxMalformed, got {other:?}"),
            }
        }
    }

    /// An XDR error on the send step keeps only the echoed host and port.
    #[test]
    fn map_send_error_scrubs_an_xdr_error() {
        match map_send_error(&xdr_error(), &RpcEndpoint::plain(ENDPOINT), 30) {
            WalletError::Protocol(ProtocolError::XdrCodecFailed { detail }) => {
                assert_scrubbed("xdr", &detail);
            }
            other => panic!("expected XdrCodecFailed, got {other:?}"),
        }
    }

    /// A submission timeout on the send step maps to `RpcTimeout` with the
    /// endpoint authority and caller timeout.
    #[test]
    fn map_send_error_maps_a_submission_timeout() {
        match map_send_error(
            &stellar_rpc_client::Error::TransactionSubmissionTimeout,
            &RpcEndpoint::plain(ENDPOINT),
            30,
        ) {
            WalletError::Network(NetworkError::RpcTimeout { url, timeout_secs }) => {
                assert_eq!(url, ENDPOINT_AUTHORITY);
                assert_eq!(timeout_secs, 30);
            }
            other => panic!("expected RpcTimeout, got {other:?}"),
        }
    }

    /// Any other send error, here a JSON-RPC error object, keeps only the
    /// echoed host and port in its reason.
    #[test]
    fn map_send_error_scrubs_a_json_rpc_error_object() {
        for (case, raw) in ERROR_OBJECTS {
            match map_send_error(&call_error(raw), &RpcEndpoint::plain(ENDPOINT), 30) {
                WalletError::Network(NetworkError::RpcUnreachable { url, reason }) => {
                    assert_eq!(url, ENDPOINT_AUTHORITY, "{case}");
                    assert_scrubbed(case, &reason);
                }
                other => panic!("{case}: expected RpcUnreachable, got {other:?}"),
            }
        }
    }

    /// The generic mapping of an XDR error keeps only the echoed host and port.
    #[test]
    fn map_rpc_error_generic_scrubs_an_xdr_error() {
        match map_rpc_error_generic(&xdr_error(), &RpcEndpoint::plain(ENDPOINT), 30) {
            WalletError::Protocol(ProtocolError::XdrCodecFailed { detail }) => {
                assert_scrubbed("xdr", &detail);
            }
            other => panic!("expected XdrCodecFailed, got {other:?}"),
        }
    }

    /// The generic mapping of a JSON-RPC error object keeps only the echoed
    /// host and port in its reason.
    #[test]
    fn map_rpc_error_generic_scrubs_a_json_rpc_error_object() {
        for (case, raw) in ERROR_OBJECTS {
            match map_rpc_error_generic(&call_error(raw), &RpcEndpoint::plain(ENDPOINT), 30) {
                WalletError::Network(NetworkError::RpcUnreachable { url, reason }) => {
                    assert_eq!(url, ENDPOINT_AUTHORITY, "{case}");
                    assert_scrubbed(case, &reason);
                }
                other => panic!("{case}: expected RpcUnreachable, got {other:?}"),
            }
        }
    }

    #[test]
    fn is_mainnet_url_detects_mainnet() {
        assert!(is_mainnet_url("https://mainnet.stellar.org"));
        assert!(is_mainnet_url("https://soroban.mainnet.stellar.org"));
        assert!(is_mainnet_url("https://pubnet.example.org"));
        assert!(is_mainnet_url("https://RPC.PUBNET.example.org/rpc"));
        assert!(
            is_mainnet_url("https://exa mple/pubnet"),
            "the whole text of an unparsable URL counts"
        );
    }

    #[test]
    fn is_mainnet_url_allows_testnet() {
        assert!(!is_mainnet_url("https://soroban-testnet.stellar.org"));
        assert!(!is_mainnet_url("http://localhost:8000"));
        assert!(!is_mainnet_url("https://horizon-testnet.stellar.org"));
        assert!(
            !is_mainnet_url("https://rpc.example.org/pubnet?net=mainnet.stellar"),
            "only the host names the network"
        );
    }

    #[test]
    fn refuse_mainnet_write_refuses_mainnet_passphrase_with_testnet_url() {
        let result =
            refuse_mainnet_write(MAINNET_PASSPHRASE, "https://soroban-testnet.stellar.org");
        assert!(
            matches!(result, Err(NetworkError::MainnetWriteForbidden)),
            "the mainnet passphrase must refuse: {result:?}"
        );
    }

    #[test]
    fn refuse_mainnet_write_refuses_testnet_passphrase_with_mainnet_url() {
        let result = refuse_mainnet_write(
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            "https://rpc.pubnet.example.org",
        );
        assert!(
            matches!(result, Err(NetworkError::MainnetWriteForbidden)),
            "a mainnet-pattern URL must refuse: {result:?}"
        );
    }

    #[test]
    fn refuse_mainnet_write_passes_testnet_passphrase_with_testnet_url() {
        let result = refuse_mainnet_write(
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            "https://soroban-testnet.stellar.org",
        );
        assert!(result.is_ok(), "testnet inputs must pass: {result:?}");
    }

    #[test]
    fn poll_interval_is_two_seconds() {
        assert_eq!(POLL_INTERVAL, Duration::from_secs(2));
    }

    #[test]
    fn redact_tx_hash_long() {
        let hash = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let r = redact_tx_hash(hash);
        assert!(r.starts_with("abcdef01"));
        assert!(r.ends_with("23456789"));
        assert!(r.contains("..."));
    }

    #[test]
    fn redact_tx_hash_short() {
        let hash = "abcd1234";
        assert_eq!(redact_tx_hash(hash), hash);
    }

    #[test]
    fn redact_tx_hash_multibyte_utf8_does_not_panic() {
        // 'é' is 2 bytes; placing it at byte 7 crosses byte 8.
        let hash = format!("abcdef0{}1234567890abcdef", "é");
        let r = redact_tx_hash(&hash);
        assert_eq!(r, "abcdef0é...90abcdef");
    }

    #[test]
    fn redact_tx_hash_multibyte_suffix_does_not_panic() {
        // 'é' crosses the byte offset eight bytes from the end.
        let hash = "0123456789abcdefé1234567";
        assert_eq!(redact_tx_hash(hash), "01234567...é1234567");
    }

    #[test]
    fn redact_tx_hash_short_multibyte_is_unchanged() {
        let hash = "é".repeat(16);
        assert_eq!(redact_tx_hash(&hash), hash);
    }

    #[test]
    fn submission_result_carries_software_signer_kind() {
        let result = SubmissionResult {
            tx_hash: "00".repeat(32),
            ledger: 123,
            signer_kind: Some(SubmissionSignerKind::Software),
        };

        assert_eq!(result.signer_kind, Some(SubmissionSignerKind::Software));
        let json = serde_json::to_value(&result).expect("SubmissionResult serializes");
        assert_eq!(json["signer_kind"], "software");
    }

    #[tokio::test]
    async fn mainnet_passphrase_rejected_at_submit_layer() {
        #[allow(clippy::unwrap_used, reason = "test-only construction")]
        let client = crate::StellarRpcClient::new("https://soroban-testnet.stellar.org").unwrap();
        // Primary guard: passphrase comparison.
        let result = submit_transaction_and_wait(
            &client,
            "AAAAAA==",
            Duration::from_secs(5),
            MAINNET_PASSPHRASE,
            None,
            None,
        )
        .await;
        assert!(
            matches!(
                result,
                Err(WalletError::Network(NetworkError::MainnetWriteForbidden))
            ),
            "mainnet passphrase must be rejected: {result:?}"
        );
    }

    #[tokio::test]
    async fn invalid_envelope_xdr_returns_protocol_error() {
        #[allow(clippy::unwrap_used, reason = "test-only construction")]
        let client = crate::StellarRpcClient::new("https://soroban-testnet.stellar.org").unwrap();
        let result = submit_transaction_and_wait(
            &client,
            "not-valid-base64-xdr",
            Duration::from_secs(5),
            "Test SDF Network ; September 2015",
            None,
            None,
        )
        .await;
        assert!(
            matches!(result, Err(WalletError::Protocol(_))),
            "invalid XDR must return Protocol error, got: {result:?}"
        );
    }

    /// Typed map for NO_TRUST surfaces TrustlineMissing.
    #[test]
    fn map_operation_result_no_trust_surfaces_trustline_missing() {
        use stellar_xdr::OperationResultTr;
        let op = OperationResult::OpInner(OperationResultTr::Payment(PaymentResult::NoTrust));
        let err = map_operation_result(&op, None, None);
        assert!(
            matches!(
                err,
                WalletError::Ledger(LedgerError::TrustlineMissing { .. })
            ),
            "PAYMENT_NO_TRUST must map to TrustlineMissing, got: {err:?}"
        );
    }

    /// Typed TxBadSeq maps to SubmissionError::SequenceNumberStale (code
    /// "submission.sequence_number_stale").
    ///
    /// Regression lock: `map_failed_result` must NOT fall through to the
    /// `other => OpFailed` arm for `TransactionResultResult::TxBadSeq`.
    /// Callers must be able to match the stable error code without relying on
    /// fragile XDR Debug-format substring matching.
    #[test]
    fn map_failed_result_txbadseq_surfaces_sequence_number_stale() {
        use stellar_agent_core::error::SubmissionError;
        use stellar_xdr::{TransactionResultExt, TransactionResultResult};

        // fee_charged is Uint64 = u64 (type alias, not a newtype).
        let result = TransactionResult {
            fee_charged: 100,
            result: TransactionResultResult::TxBadSeq,
            ext: TransactionResultExt::V0,
        };
        let err = map_failed_result(Some(&result), None);
        assert!(
            matches!(
                err,
                WalletError::Submission(SubmissionError::SequenceNumberStale)
            ),
            "TxBadSeq TransactionResult must map to SequenceNumberStale, got: {err:?}"
        );
        // WalletError::code() is an inherent method on WalletError.
        assert_eq!(
            err.code(),
            "submission.sequence_number_stale",
            "error code must be submission.sequence_number_stale; got: {}",
            err.code()
        );
    }

    /// `TxFeeBumpInnerFailed` maps to `SubmissionError::FeeBumpInnerRejected` with
    /// code `"submission.feebump_inner_rejected"`, carrying the inner result code
    /// name and a redacted inner tx hash.
    ///
    /// Tests `map_failed_result` with a synthetic `TxFeeBumpInnerFailed` result.
    #[test]
    fn map_failed_result_txfeebump_inner_failed_surfaces_feebump_inner_rejected() {
        use stellar_agent_core::error::SubmissionError;
        use stellar_xdr::{
            Hash, InnerTransactionResult, InnerTransactionResultExt, InnerTransactionResultPair,
            InnerTransactionResultResult, TransactionResultExt, TransactionResultResult,
        };

        // Build a synthetic InnerTransactionResultPair with TxBadAuth inner result.
        let inner_hash = Hash([0xabu8; 32]); // 32 bytes of 0xab
        let pair = InnerTransactionResultPair {
            transaction_hash: inner_hash.clone(),
            result: InnerTransactionResult {
                fee_charged: 100,
                result: InnerTransactionResultResult::TxBadAuth,
                ext: InnerTransactionResultExt::V0,
            },
        };

        let tx_result = TransactionResult {
            fee_charged: 200,
            result: TransactionResultResult::TxFeeBumpInnerFailed(pair),
            ext: TransactionResultExt::V0,
        };

        let err = map_failed_result(Some(&tx_result), None);

        // Must be FeeBumpInnerRejected, not a generic OpFailed.
        let (inner_result_code, inner_tx_hash_redacted) = match &err {
            WalletError::Submission(SubmissionError::FeeBumpInnerRejected {
                inner_result_code,
                inner_tx_hash_redacted,
            }) => (inner_result_code.as_str(), inner_tx_hash_redacted.as_str()),
            other => {
                panic!("TxFeeBumpInnerFailed must map to FeeBumpInnerRejected, got: {other:?}")
            }
        };

        // inner_result_code must be the public enum name.
        assert_eq!(
            inner_result_code, "TxBadAuth",
            "inner_result_code must be 'TxBadAuth', got: {inner_result_code}"
        );

        // inner_tx_hash_redacted must be first-8-last-8 of the hex-encoded hash.
        // 0xab = 171 decimal → hex "ab"; 32 bytes → 64 hex chars "abab...abab".
        assert!(
            inner_tx_hash_redacted.len() < 64,
            "hash must be redacted, got full-length: {inner_tx_hash_redacted}"
        );
        assert!(
            inner_tx_hash_redacted.starts_with("abababab"),
            "redacted hash must start with first 8 hex chars 'abababab', got: {inner_tx_hash_redacted}"
        );
        assert!(
            inner_tx_hash_redacted.ends_with("abababab"),
            "redacted hash must end with last 8 hex chars 'abababab', got: {inner_tx_hash_redacted}"
        );
        assert!(
            inner_tx_hash_redacted.contains("..."),
            "redacted hash must contain '...', got: {inner_tx_hash_redacted}"
        );

        // Wire code must be the stable feebump_inner_rejected code.
        assert_eq!(
            err.code(),
            "submission.feebump_inner_rejected",
            "wire code must be submission.feebump_inner_rejected, got: {}",
            err.code()
        );
    }

    /// `TxFeeBumpInnerSuccess` in the FAILED-branch `map_failed_result` call maps
    /// to a defensive `LedgerError::OpFailed`, not `FeeBumpInnerRejected`.
    ///
    /// Against stellar-rpc 26.x, `TxFeeBumpInnerSuccess` never appears in a
    /// FAILED-status response: stellar-go classifies an inner-applied fee-bump
    /// as `Successful()` and surfaces it as `status: SUCCESS` (CAP-15
    /// Application-and-Results: "inner applied" ⇒ `txFEE_BUMP_INNER_SUCCESS`).
    ///
    /// The defensive arm is retained as belt-and-suspenders: a structurally-valid
    /// XDR variant that does not currently appear in practice should still map to
    /// a non-success outcome rather than silently recording a false Success.
    /// It MUST NOT map to `FeeBumpInnerRejected`, the inner tx applied, so
    /// `OpFailed` is the correct honest signal.
    #[test]
    fn map_failed_result_txfeebump_inner_success_maps_defensive() {
        use stellar_xdr::{
            Hash, InnerTransactionResult, InnerTransactionResultExt, InnerTransactionResultPair,
            InnerTransactionResultResult, TransactionResultExt, TransactionResultResult,
        };

        let pair = InnerTransactionResultPair {
            transaction_hash: Hash([0u8; 32]),
            result: InnerTransactionResult {
                fee_charged: 100,
                result: InnerTransactionResultResult::TxSuccess(vec![].try_into().unwrap()),
                ext: InnerTransactionResultExt::V0,
            },
        };

        let tx_result = TransactionResult {
            fee_charged: 200,
            result: TransactionResultResult::TxFeeBumpInnerSuccess(pair),
            ext: TransactionResultExt::V0,
        };

        let err = map_failed_result(Some(&tx_result), None);
        // Must NOT be FeeBumpInnerRejected, the inner tx applied.
        // Maps to the defensive OpFailed arm.
        assert!(
            matches!(err, WalletError::Ledger(LedgerError::OpFailed { .. })),
            "TxFeeBumpInnerSuccess must map to LedgerError::OpFailed, got: {err:?}"
        );
        assert_eq!(err.code(), "ledger.op_failed");
    }

    // ── Confirmation poll deadline ───────────────────────────────────────────

    /// A recorder that keeps every outcome it is handed, in order.
    #[derive(Default)]
    struct Outcomes(std::sync::Mutex<Vec<SubmissionOutcome>>);

    #[async_trait::async_trait]
    impl SubmissionRecorder for Outcomes {
        async fn pre_send(&self, _intent: &SubmissionIntent) -> Result<(), WalletError> {
            Ok(())
        }

        async fn outcome(&self, _intent: &SubmissionIntent, outcome: &SubmissionOutcome) {
            self.0.lock().unwrap().push(outcome.clone());
        }
    }

    fn poll_intent() -> SubmissionIntent {
        SubmissionIntent {
            chain_scope: crate::policy_state::ChainScope::for_chain(
                stellar_agent_core::profile::caip2::Caip2::Testnet,
            ),
            envelope_hash: "ab".repeat(32),
            tx_hash: "cd".repeat(32),
            source: "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL".to_owned(),
            sequence: 1,
            max_time: 0,
            submission_ledger: 1,
            submission_anchor: None,
            send_by_ms: None,
            destinations: Default::default(),
        }
    }

    /// A lost send answer and both error exits of the poll return the hash of
    /// the sent transaction, with and without a recorder.
    #[tokio::test(start_paused = true)]
    async fn an_unknown_outcome_returns_the_hash_without_a_recorder() {
        let intent = poll_intent();
        let endpoint = RpcEndpoint::plain(ENDPOINT);
        let recorder = Outcomes::default();
        for recorder in [None, Some(&recorder as &dyn SubmissionRecorder)] {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            let mut errors = vec![
                handle_send_failure(
                    recorder,
                    &intent,
                    &stellar_rpc_client::Error::JsonRpc(
                        jsonrpsee_core::ClientError::RequestTimeout,
                    ),
                    false,
                    &endpoint,
                    2,
                    FailureWitness::Primary,
                )
                .await,
            ];
            for unusable in ["error", "status"] {
                errors.push(
                    poll_for_confirmation(
                        || {
                            std::future::ready(if unusable == "error" {
                                Err(stellar_rpc_client::Error::InvalidResponse)
                            } else {
                                Ok(answer("UNKNOWN_FUTURE_STATUS"))
                            })
                        },
                        &endpoint,
                        deadline,
                        2,
                        &intent,
                        None,
                        [0xcd; 32],
                        recorder,
                        None,
                        FailureWitness::Primary,
                    )
                    .await
                    .unwrap_err(),
                );
            }
            for error in errors {
                assert!(
                    matches!(
                        &error,
                        WalletError::Submission(SubmissionError::TxTimeout { tx_hash, seconds: 2 })
                            if *tx_hash == intent.tx_hash
                    ),
                    "{error:?}"
                );
            }
        }
        let recorded = recorder.0.lock().unwrap();
        assert_eq!(recorded.len(), 3);
        assert!(
            recorded
                .iter()
                .all(|outcome| matches!(outcome, SubmissionOutcome::TransportAfterSend { .. })),
            "{recorded:?}"
        );
    }

    #[tokio::test]
    async fn unbound_oracle_failed_answer_reports_uncertainty() {
        let recorder = Outcomes::default();
        let intent = poll_intent();
        let error = settle_failed_answer(
            &answer("FAILED"),
            None,
            [0xcd; 32],
            FailureWitness::Oracle(Err("the authorization binds no signed oracle host")),
            tokio::time::Instant::now() + Duration::from_secs(2),
            2,
            &intent,
            Some(&recorder),
        )
        .await;
        assert_eq!(error.code(), "submission.tx_timeout");
        assert!(
            matches!(recorder.0.lock().unwrap().as_slice(), [SubmissionOutcome::TransportAfterSend { error }]
            if error.contains("the authorization binds no signed oracle host"))
        );
    }

    #[tokio::test]
    async fn authorized_send_refusal_reports_uncertainty() {
        let recorder = Outcomes::default();
        let error = handle_send_failure(
            Some(&recorder),
            &poll_intent(),
            &stellar_rpc_client::Error::TransactionSubmissionFailed("TxBadAuth".into()),
            true,
            &RpcEndpoint::plain("https://rpc.example.invalid"),
            2,
            FailureWitness::Oracle(Err("the profile names no oracle")),
        )
        .await;
        assert_eq!(error.code(), "submission.tx_timeout");
        assert!(matches!(
            recorder.0.lock().unwrap().as_slice(),
            [SubmissionOutcome::TransportAfterSend { .. }]
        ));
    }

    #[tokio::test]
    async fn authorized_unsent_expiry_remains_authorization_refusal() {
        let recorder = Outcomes::default();
        let result = refuse_past_send_by(
            &RpcEndpoint::plain("https://rpc.example.invalid"),
            &poll_intent(),
            0,
            Duration::from_secs(2),
            Some(&recorder),
            FailureWitness::Oracle(Err("the profile names no oracle")),
        )
        .await;
        assert!(matches!(
            result,
            SentByError::Elapsed {
                stage: PreSendStage::Send,
                sent_tx_hash: None
            }
        ));
        assert!(
            matches!(recorder.0.lock().unwrap().as_slice(), [SubmissionOutcome::NotSent { code, .. }]
            if code == "network.protected_authorization_refused")
        );
    }

    /// An answer that becomes ready only at the deadline is not accepted: the
    /// poll records the timeout whatever the answer says, and returns
    /// `submission.tx_timeout`.
    ///
    /// Deterministic through the poll seam and a paused clock. The scripted
    /// request completes on the deadline's own timer tick, and Tokio polls the
    /// request before its deadline timer, so the answer comes back through
    /// `timeout_at` as a completed result; the premise check below shows this.
    /// Only the deadline check after the await keeps it from being read.
    #[tokio::test(start_paused = true)]
    async fn an_answer_ready_only_at_the_deadline_is_not_accepted() {
        assert_answer_wins_at_deadline().await;

        for status in ["SUCCESS", "FAILED"] {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
            let intent = poll_intent();
            let recorder = Outcomes::default();
            let polls = std::sync::atomic::AtomicU32::new(0);

            let result = poll_for_confirmation(
                || {
                    polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    async move {
                        tokio::time::sleep_until(deadline).await;
                        Ok(answer(status))
                    }
                },
                &RpcEndpoint::plain("http://127.0.0.1:9"),
                deadline,
                1,
                &intent,
                None,
                [0xcd; 32],
                Some(&recorder),
                None,
                FailureWitness::Primary,
            )
            .await;

            match result {
                Err(WalletError::Submission(SubmissionError::TxTimeout { tx_hash, seconds })) => {
                    assert_eq!(tx_hash, intent.tx_hash, "{status}");
                    assert_eq!(seconds, 1, "{status}");
                }
                other => panic!("{status} at the deadline must time out; got {other:?}"),
            }
            assert_eq!(
                *recorder.0.lock().unwrap(),
                vec![SubmissionOutcome::Timeout {
                    tx_hash: intent.tx_hash.clone(),
                }],
                "{status}: the timeout is recorded and nothing else"
            );
            assert_eq!(
                polls.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "{status}: one request, then the deadline"
            );
        }
    }

    async fn assert_no_poll_after_deadline(transient: bool) {
        let intent = poll_intent();
        let recorder = Outcomes::default();
        let polls = std::cell::Cell::new(0);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let result = poll_for_confirmation(
            || {
                polls.set(polls.get() + 1);
                std::future::ready(if transient {
                    Err(stellar_rpc_client::Error::JsonRpc(
                        jsonrpsee_core::ClientError::Custom("transient".into()),
                    ))
                } else {
                    Ok(answer("NOT_FOUND"))
                })
            },
            &RpcEndpoint::plain(ENDPOINT),
            deadline,
            1,
            &intent,
            None,
            [0xcd; 32],
            Some(&recorder),
            None,
            FailureWitness::Primary,
        )
        .await;
        assert_eq!(polls.get(), 1, "no poll starts after the clamped sleep");
        assert!(
            matches!(result,
                Err(WalletError::Submission(SubmissionError::TxTimeout { ref tx_hash, seconds: 1 }))
                    if tx_hash == &intent.tx_hash
            ),
            "the poll ends with the deadline outcome: {result:?}"
        );
        assert_eq!(
            *recorder.0.lock().unwrap(),
            vec![SubmissionOutcome::Timeout {
                tx_hash: intent.tx_hash,
            }]
        );
        assert_eq!(tokio::time::Instant::now(), deadline);
    }

    #[tokio::test(start_paused = true)]
    async fn no_poll_starts_after_the_not_found_sleep_reaches_the_deadline() {
        assert_no_poll_after_deadline(false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn no_poll_starts_after_the_transient_sleep_reaches_the_deadline() {
        assert_no_poll_after_deadline(true).await;
    }

    // ── The pre-send budget ──────────────────────────────────────────────────

    /// The error of a budgeted read sequence whose send phase was never
    /// reached.
    fn not_reached<T>(
        _: T,
        _: tokio::time::Instant,
    ) -> std::future::Ready<Result<(), SentByError>> {
        panic!("the send phase is not reached")
    }

    /// Two reads that each take longer than the caller's one-second timeout
    /// run under the budget, receive its end as their deadline, and the
    /// send phase is reached.
    #[tokio::test(start_paused = true)]
    async fn pre_send_budget_lets_a_read_slower_than_the_timeout_reach_the_send() {
        let start = tokio::time::Instant::now();
        let deadlines = std::sync::Mutex::new(Vec::new());
        let deadlines = &deadlines;
        let reached = budgeted_submission(
            None,
            Duration::from_secs(1),
            |budget| async move {
                budget
                    .read(
                        PreSendStage::EndpointIdentity,
                        IDENTITY_PROBE_READ,
                        |deadline| {
                            deadlines.lock().unwrap().push(deadline);
                            async {
                                tokio::time::sleep(Duration::from_secs(2)).await;
                                Ok(())
                            }
                        },
                    )
                    .await?;
                budget
                    .read(
                        PreSendStage::SignatureBinding,
                        SIGNER_SET_READ,
                        |deadline| {
                            deadlines.lock().unwrap().push(deadline);
                            async {
                                tokio::time::sleep(Duration::from_secs(2)).await;
                                Ok(7_u32)
                            }
                        },
                    )
                    .await
            },
            |ledger, _| async move { Ok::<_, SentByError>(ledger) },
        )
        .await;

        assert_eq!(reached.unwrap(), 7, "the send phase is reached");
        assert_eq!(
            *deadlines.lock().unwrap(),
            [start + PRE_SEND_BUDGET, start + PRE_SEND_BUDGET],
            "both reads end at the budget, counted from the first"
        );
        assert_eq!(tokio::time::Instant::now(), start + Duration::from_secs(4));
    }

    /// The send deadline is armed when the send phase begins, after reads
    /// and a record that together outlast the timeout: it equals the
    /// send-phase start plus the timeout, and the confirmation poll runs
    /// until exactly then.
    #[tokio::test(start_paused = true)]
    async fn pre_send_budget_keeps_the_callers_timeout_for_the_poll() {
        let timeout = Duration::from_secs(3);
        let start = tokio::time::Instant::now();
        let intent = poll_intent();
        let recorder = Outcomes::default();
        let (intent, recorder) = (&intent, &recorder);
        let result = budgeted_submission(
            None,
            timeout,
            |budget| async move {
                budget
                    .read(
                        PreSendStage::EndpointIdentity,
                        IDENTITY_PROBE_READ,
                        |_| async {
                            tokio::time::sleep(Duration::from_secs(4)).await;
                            Ok(())
                        },
                    )
                    .await?;
                // The pre-send record.
                tokio::time::sleep(Duration::from_secs(2)).await;
                Ok(tokio::time::Instant::now())
            },
            |phase_start, send_deadline| async move {
                assert_eq!(send_deadline, phase_start + timeout);
                assert_eq!(send_deadline, start + Duration::from_secs(6) + timeout);
                poll_for_confirmation(
                    || std::future::ready(Ok(answer("NOT_FOUND"))),
                    &RpcEndpoint::plain(ENDPOINT),
                    send_deadline,
                    timeout.as_secs(),
                    intent,
                    None,
                    [0xcd; 32],
                    Some(recorder),
                    None,
                    FailureWitness::Primary,
                )
                .await
                .map_err(SentByError::Failed)
            },
        )
        .await;

        assert!(
            matches!(
                result,
                Err(SentByError::Failed(WalletError::Submission(
                    SubmissionError::TxTimeout { seconds: 3, .. }
                )))
            ),
            "{result:?}"
        );
        assert_eq!(
            tokio::time::Instant::now(),
            start + Duration::from_secs(6) + timeout,
            "the poll ends at the send deadline"
        );
        assert_eq!(
            *recorder.0.lock().unwrap(),
            vec![SubmissionOutcome::Timeout {
                tx_hash: intent.tx_hash.clone(),
            }]
        );
    }

    /// Asserts that `result` is the budget refusal of `read`.
    fn assert_budget_refusal<T: std::fmt::Debug>(result: Result<T, SentByError>, read: &str) {
        match result {
            Err(SentByError::Failed(error)) => {
                assert_eq!(
                    error.code(),
                    "network.pre_send_timeout",
                    "{read}: {error:?}"
                );
                assert_eq!(
                    error.message(),
                    format!(
                        "the {read} did not answer within the pre-send budget of 30 s; nothing \
                         was sent"
                    )
                );
            }
            other => panic!("{read}: expected the budget refusal, got {other:?}"),
        }
    }

    /// Each read refuses with the budget code when the budget cuts it, and
    /// when it fails with its own error at the budget's end. The message
    /// names the read and the seconds, and nothing after the read runs.
    #[tokio::test(start_paused = true)]
    async fn pre_send_budget_refuses_each_read_with_one_code() {
        for (stage, read) in [
            (PreSendStage::EndpointIdentity, IDENTITY_PROBE_READ),
            (PreSendStage::SignatureBinding, SIGNER_SET_READ),
        ] {
            for fails_late in [false, true] {
                let recorded = std::sync::atomic::AtomicBool::new(false);
                let recorded = &recorded;
                let result = budgeted_submission(
                    None,
                    Duration::from_secs(60),
                    |budget| async move {
                        if stage == PreSendStage::SignatureBinding {
                            budget
                                .read(PreSendStage::EndpointIdentity, IDENTITY_PROBE_READ, |_| {
                                    std::future::ready(Ok(()))
                                })
                                .await?;
                        }
                        budget
                            .read(stage, read, |deadline| async move {
                                if fails_late {
                                    tokio::time::sleep_until(deadline).await;
                                    Err(WalletError::Network(NetworkError::RpcTimeout {
                                        url: ENDPOINT_AUTHORITY.to_owned(),
                                        timeout_secs: 60,
                                    }))
                                } else {
                                    std::future::pending::<Result<(), WalletError>>().await
                                }
                            })
                            .await?;
                        recorded.store(true, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    },
                    not_reached,
                )
                .await;
                assert_budget_refusal(result, read);
                assert!(
                    !recorded.load(std::sync::atomic::Ordering::SeqCst),
                    "{read}: nothing is recorded"
                );
            }
        }
    }

    /// A send-by instant before the budget's end ends the reads instead:
    /// the read receives it as its deadline, and its cut is the send-by
    /// refusal at the read's stage. A send-by instant after the budget's
    /// end leaves the budget's refusal.
    #[tokio::test(start_paused = true)]
    async fn pre_send_budget_ends_at_an_earlier_send_by() {
        let start = tokio::time::Instant::now();
        let send_by = start + Duration::from_secs(5);
        let result = budgeted_submission(
            Some(send_by),
            Duration::from_secs(60),
            |budget| async move {
                budget
                    .read(
                        PreSendStage::EndpointIdentity,
                        IDENTITY_PROBE_READ,
                        |deadline| {
                            assert_eq!(deadline, send_by);
                            async {
                                tokio::time::sleep(Duration::from_secs(10)).await;
                                Ok(())
                            }
                        },
                    )
                    .await
            },
            not_reached,
        )
        .await;
        assert!(
            matches!(
                result,
                Err(SentByError::Elapsed {
                    stage: PreSendStage::EndpointIdentity,
                    sent_tx_hash: None,
                })
            ),
            "{result:?}"
        );
        assert_eq!(tokio::time::Instant::now(), send_by);

        let start = tokio::time::Instant::now();
        let result = budgeted_submission(
            Some(start + Duration::from_secs(60)),
            Duration::from_secs(60),
            |budget| async move {
                budget
                    .read(
                        PreSendStage::SignatureBinding,
                        SIGNER_SET_READ,
                        |deadline| {
                            assert_eq!(deadline, start + PRE_SEND_BUDGET);
                            async {
                                tokio::time::sleep(Duration::from_secs(40)).await;
                                Ok(())
                            }
                        },
                    )
                    .await
            },
            not_reached,
        )
        .await;
        assert_budget_refusal(result, SIGNER_SET_READ);
    }

    // ── TRY_AGAIN_LATER ──────────────────────────────────────────────────────

    /// A `sendTransaction` answer with `status`, naming the transaction of
    /// [`poll_intent`].
    fn send_answer(status: &str) -> stellar_rpc_client::SendTransactionResponse {
        stellar_rpc_client::SendTransactionResponse {
            hash: poll_intent().tx_hash,
            status: status.to_owned(),
            error_result_xdr: None,
            latest_ledger: 1000,
            latest_ledger_close_time: 1_699_999_999,
        }
    }

    /// A decoded signed envelope to send.
    fn send_envelope() -> TransactionEnvelope {
        use stellar_xdr::Limits;
        TransactionEnvelope::from_xdr_base64(
            stellar_agent_test_support::signed_envelope::SignedTestEnvelope::for_source([0x51; 32])
                .envelope_xdr(),
            Limits::none(),
        )
        .unwrap()
    }

    /// Runs the send phase of [`poll_intent`] against `answers`, one per
    /// send in order, the last repeated, with every confirmation poll
    /// answering `SUCCESS`. Returns the result, the bytes of every send and
    /// the recorded outcomes.
    async fn send_through(
        answers: &[&str],
        send_by: Option<tokio::time::Instant>,
        send_deadline: tokio::time::Instant,
    ) -> (
        Result<SubmissionResult, SentByError>,
        Vec<String>,
        Vec<SubmissionOutcome>,
    ) {
        use stellar_xdr::{Limits, WriteXdr as _};
        let envelope = send_envelope();
        let intent = poll_intent();
        let recorder = Outcomes::default();
        let sent = std::sync::Mutex::new(Vec::new());
        let result = send_and_confirm_through(
            |envelope: &TransactionEnvelope| {
                let mut sent = sent.lock().unwrap();
                sent.push(envelope.to_xdr_base64(Limits::none()).unwrap());
                let status = answers[(sent.len() - 1).min(answers.len() - 1)];
                std::future::ready(Ok(send_answer(status)))
            },
            || std::future::ready(Ok(answer("SUCCESS"))),
            &RpcEndpoint::plain(ENDPOINT),
            SendPhase {
                envelope: &envelope,
                intent: &intent,
                send_by,
                send_deadline,
                timeout: Duration::from_secs(10),
                recorder: Some(&recorder),
                signer_kind: None,
                witness: FailureWitness::Primary,
            },
        )
        .await;
        let outcomes = recorder.0.lock().unwrap().clone();
        (result, sent.into_inner().unwrap(), outcomes)
    }

    /// `TRY_AGAIN_LATER` resends the same bytes until the endpoint takes
    /// them, and the accepted send confirms.
    #[tokio::test(start_paused = true)]
    async fn try_again_later_resends_the_same_bytes_until_pending() {
        use stellar_xdr::{Limits, WriteXdr as _};
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let (result, sent, outcomes) = send_through(
            &["TRY_AGAIN_LATER", "TRY_AGAIN_LATER", "PENDING"],
            None,
            deadline,
        )
        .await;

        let result = result.expect("the third send is taken and confirms");
        assert_eq!(result.tx_hash, poll_intent().tx_hash);
        let bytes = send_envelope().to_xdr_base64(Limits::none()).unwrap();
        assert_eq!(
            sent,
            [bytes.clone(), bytes.clone(), bytes],
            "the same bytes, three times"
        );
        assert_eq!(
            outcomes,
            [SubmissionOutcome::Success {
                ledger: Some(7),
                created_at: None,
            }]
        );
    }

    /// `TRY_AGAIN_LATER` until the send deadline, and until a send-by
    /// instant after a first attempt, ends without a resolved status: the
    /// recorder is told the outcome is unknown, and the call returns the
    /// timeout shape naming the transaction.
    #[tokio::test(start_paused = true)]
    async fn try_again_later_until_the_deadline_records_transport_after_send() {
        let start = tokio::time::Instant::now();
        let deadline = start + Duration::from_secs(3);
        let (result, sent, outcomes) = send_through(&["TRY_AGAIN_LATER"], None, deadline).await;
        match result {
            Err(SentByError::Failed(WalletError::Submission(SubmissionError::TxTimeout {
                tx_hash,
                seconds: 10,
            }))) => assert_eq!(tx_hash, poll_intent().tx_hash),
            other => panic!("expected the timeout shape, got {other:?}"),
        }
        assert!(!sent.is_empty());
        assert!(tokio::time::Instant::now() <= deadline);
        assert!(
            matches!(
                outcomes.as_slice(),
                [SubmissionOutcome::TransportAfterSend { .. }]
            ),
            "{outcomes:?}"
        );

        let start = tokio::time::Instant::now();
        let send_by = start + Duration::from_millis(1);
        let (result, sent, outcomes) = send_through(
            &["TRY_AGAIN_LATER"],
            Some(send_by),
            start + Duration::from_secs(60),
        )
        .await;
        match result {
            Err(SentByError::Elapsed {
                stage: PreSendStage::Send,
                sent_tx_hash: Some(tx_hash),
            }) => assert_eq!(tx_hash, poll_intent().tx_hash),
            other => panic!("expected the send-by refusal after a send, got {other:?}"),
        }
        assert_eq!(sent.len(), 1, "no attempt starts after the send-by instant");
        assert!(
            matches!(
                outcomes.as_slice(),
                [SubmissionOutcome::TransportAfterSend { .. }]
            ),
            "{outcomes:?}"
        );
    }

    #[tokio::test]
    async fn exposed_recorder_wraps_identityless_exposure_and_converts_not_sent() {
        let (plan, _) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
        let exposure = crate::IntentProof::new(None, plan).expose();
        assert!(exposure.intent_id().is_none());
        let outcomes = Outcomes::default();
        assert!(exposed_recorder(Some(&outcomes), None).is_none());
        let bound = exposed_recorder(Some(&outcomes), Some(&exposure)).unwrap();
        let intent = poll_intent();
        bound
            .outcome(
                &intent,
                &SubmissionOutcome::NotSent {
                    code: "network.rpc_timeout".to_owned(),
                    error: "past send-by".to_owned(),
                },
            )
            .await;
        assert_eq!(
            *outcomes.0.lock().unwrap(),
            vec![SubmissionOutcome::Rejected {
                code: "network.rpc_timeout".to_owned(),
                error: "past send-by".to_owned(),
                sequence_unused: false,
            }]
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn exposed_endpoint_read_failures_retain_records_with_or_without_intent_id() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::sync::{Arc, Mutex};
        use stellar_agent_core::approval::{
            ApprovalKind, ConsumedOutcome, PendingApproval, PendingApprovalStore,
        };
        use stellar_agent_core::audit_log::AuditWriter;
        use stellar_agent_core::audit_log::reader::{
            ValueActionSettlement, try_value_action_settlement,
        };
        use stellar_agent_core::audit_log::schema::EventKind;
        use stellar_agent_core::audit_log::test_helpers::verified_audit_entries;
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::policy::v1::{CheckedSizing, SizingBasis};
        use stellar_agent_core::profile::caip2::{Caip2, TESTNET_PASSPHRASE};
        use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
        use stellar_agent_core::profile::schema::Profile;
        use stellar_agent_test_support::signed_envelope::{
            account_id_for_seed, get_network_result, public_key_for_seed,
        };
        use stellar_xdr::{
            ContractId, Hash, HostFunction, InvokeContractArgs, InvokeHostFunctionOp, Limits, Memo,
            MuxedAccount, Operation, OperationBody, Preconditions, ReadXdr as _, ScAddress,
            ScSymbol, SequenceNumber, Transaction, TransactionEnvelope, TransactionExt,
            TransactionV1Envelope, Uint256, WriteXdr as _,
        };
        use wiremock::matchers::{body_partial_json, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        use crate::policy_state::{ChainScope, PersistedWindowStore};
        use crate::signing::ledger_witness::LedgerWitnessCapability;
        use crate::submission_record::{ApprovalTombstone, WalletSubmissionRecorder};

        struct SpyRecorder<'a> {
            inner: WalletSubmissionRecorder<'a>,
            outcomes: Mutex<Vec<SubmissionOutcome>>,
        }

        #[async_trait::async_trait]
        impl SubmissionRecorder for SpyRecorder<'_> {
            async fn admit_signed_intent(
                &self,
                plan: &crate::SignedIntentPlan,
            ) -> Result<crate::IntentProof, WalletError> {
                self.inner.admit_signed_intent(plan).await
            }

            async fn cancel_unexposed(&self, proof: crate::IntentProof) -> Result<(), WalletError> {
                self.inner.cancel_unexposed(proof).await
            }

            async fn pre_send_bound(
                &self,
                intent: &SubmissionIntent,
                binding: &crate::IntentBinding<'_>,
            ) -> Result<(), WalletError> {
                self.inner.pre_send_bound(intent, binding).await
            }

            async fn pre_send(&self, intent: &SubmissionIntent) -> Result<(), WalletError> {
                self.inner.pre_send(intent).await
            }

            async fn outcome(&self, intent: &SubmissionIntent, outcome: &SubmissionOutcome) {
                self.outcomes.lock().unwrap().push(outcome.clone());
                self.inner.outcome(intent, outcome).await;
            }
        }

        #[derive(Clone, Copy)]
        enum FailureCase {
            EndpointIdentityError,
            EndpointIdentityElapsed,
            SignatureBindingError,
            SignatureBindingElapsed,
        }

        let cases = [
            (FailureCase::EndpointIdentityError, true, true),
            (FailureCase::EndpointIdentityError, false, false),
            (FailureCase::EndpointIdentityElapsed, true, false),
            (FailureCase::SignatureBindingError, true, false),
            (FailureCase::SignatureBindingError, false, true),
            (FailureCase::SignatureBindingElapsed, false, false),
        ];

        for (idx, (case, bound, with_capability)) in cases.into_iter().enumerate() {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let seed = [0x70 + u8::try_from(idx).unwrap(); 32];
            let pubkey = public_key_for_seed(seed);
            let source = account_id_for_seed(seed);
            let host = HostFunction::InvokeContract(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([0x15; 32]))),
                function_name: ScSymbol::try_from("call").unwrap(),
                args: Default::default(),
            });
            let mut plan = crate::SignedIntentPlan::new(
                TESTNET_PASSPHRASE,
                &source,
                &source,
                1,
                crate::intent_xdr_hash(&host).unwrap(),
                Vec::new(),
                None,
            )
            .unwrap();
            if with_capability {
                let now_inst = tokio::time::Instant::now();
                let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
                let cap = LedgerWitnessCapability::for_test(
                    ChainScope::for_chain(Caip2::Testnet),
                    [
                        "https://primary.example/rpc",
                        "https://secondary.example/rpc",
                    ],
                    [777, 778],
                    [now_inst, now_inst],
                    [now_ms, now_ms],
                    now_inst + Duration::from_secs(60),
                )
                .unwrap();
                plan = plan.with_capability(cap);
            }
            let unsigned = TransactionEnvelope::Tx(TransactionV1Envelope {
                tx: Transaction {
                    source_account: MuxedAccount::Ed25519(Uint256(pubkey)),
                    fee: 100,
                    seq_num: SequenceNumber(1),
                    cond: Preconditions::None,
                    memo: Memo::None,
                    operations: vec![Operation {
                        source_account: None,
                        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                            host_function: host,
                            auth: Default::default(),
                        }),
                    }]
                    .try_into()
                    .unwrap(),
                    ext: TransactionExt::V0,
                },
                signatures: Default::default(),
            });
            let unsigned_xdr = unsigned.to_xdr_base64(Limits::none()).unwrap();
            let signer = crate::signing::SoftwareSigningKey::new_from_bytes(seed);
            let signed_xdr = crate::signing::envelope_signing::attach_signature(
                &unsigned_xdr,
                &signer,
                TESTNET_PASSPHRASE,
            )
            .await
            .unwrap();
            let decoded =
                TransactionEnvelope::from_xdr_base64(&signed_xdr, Limits::none()).unwrap();
            let tx_hash = compute_local_tx_hash_hex(&decoded, TESTNET_PASSPHRASE).unwrap();
            let envelope_hash = envelope_hash_hex(&signed_xdr);

            let mut profile = Profile::builder_testnet_named(
                "intent",
                "read-fail-owner",
                "account",
                "read-fail-nonce",
                "account",
            )
            .build();
            let audit_path = dir.path().join("audit.jsonl");
            profile.audit_log_path = audit_path.clone();
            let audit = Arc::new(Mutex::new(AuditWriter::open(audit_path, None).unwrap()));
            let receipts = ReceiptStore::open_at(dir.path(), "intent").unwrap();
            let window = PersistedWindowStore::at_path(dir.path().join("intent.window"));
            let approvals_dir = dir.path().join("approvals");
            let approval_path = approvals_dir.join("intent.toml");
            let approval_entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"read-fail-approval",
                account_id_for_seed([0x62; 32]),
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                "1000".to_owned(),
                600_000,
            )
            .unwrap();
            let approval_nonce = approval_entry.approval_nonce.clone();
            {
                let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                let created = approval_entry.created_at_unix_ms;
                inbox.insert(approval_entry, created).unwrap();
            }
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let entries = vec![WindowEntry::new(
                StateKey::new("intent", 1, "native", 86_400),
                now,
                500,
                WindowLimit::Amount {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 10_000,
                },
            )];
            let sizing =
                CheckedSizing::for_test(SizingBasis::MeasuredValue, entries.clone()).unwrap();
            let recorder = SpyRecorder {
                inner: WalletSubmissionRecorder::new(
                    &profile,
                    "intent",
                    "stellar_pay_commit",
                    Some("stellar:testnet".to_owned()),
                    stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
                    vec![],
                    entries,
                    receipts.clone(),
                    window.clone(),
                    Some(Arc::clone(&audit)),
                    None,
                    "read-fail-test",
                    now,
                )
                .with_signing_sizing(sizing)
                .with_approval(Some(ApprovalTombstone {
                    store_dir: approvals_dir,
                    profile_name: "intent".to_owned(),
                    approval_nonce: approval_nonce.clone(),
                })),
                outcomes: Mutex::new(Vec::new()),
            };
            let exposure = if bound {
                recorder.admit_signed_intent(&plan).await.unwrap().expose()
            } else {
                crate::IntentProof::new(None, plan).expose()
            };
            assert_eq!(exposure.intent_id().is_some(), bound);

            let server = MockServer::start().await;
            let hit = Arc::new(tokio::sync::Notify::new());
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            struct HoldThenReply {
                hit: Arc<tokio::sync::Notify>,
                release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
                reply: ResponseTemplate,
            }
            impl wiremock::Respond for HoldThenReply {
                fn respond(&self, _request: &wiremock::Request) -> ResponseTemplate {
                    self.hit.notify_one();
                    if let Some(rx) = self.release.lock().unwrap().take() {
                        let _ = rx.recv();
                    }
                    self.reply.clone()
                }
            }
            match case {
                FailureCase::EndpointIdentityError => {
                    Mock::given(method("POST"))
                        .and(body_partial_json(
                            serde_json::json!({"method": "getNetwork"}),
                        ))
                        .respond_with(ResponseTemplate::new(401))
                        .mount(&server)
                        .await;
                }
                FailureCase::EndpointIdentityElapsed => {
                    // send_by is already elapsed, so getNetwork is not even issued.
                }
                FailureCase::SignatureBindingError => {
                    Mock::given(method("POST"))
                        .and(body_partial_json(
                            serde_json::json!({"method": "getNetwork"}),
                        ))
                        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": get_network_result(TESTNET_PASSPHRASE),
                        })))
                        .mount(&server)
                        .await;
                    Mock::given(method("POST"))
                        .and(body_partial_json(
                            serde_json::json!({"method": "getLedgerEntries"}),
                        ))
                        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": 2,
                            "result": {"entries": [], "latestLedger": 1000},
                        })))
                        .mount(&server)
                        .await;
                }
                FailureCase::SignatureBindingElapsed => {
                    Mock::given(method("POST"))
                        .and(body_partial_json(
                            serde_json::json!({"method": "getNetwork"}),
                        ))
                        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": get_network_result(TESTNET_PASSPHRASE),
                        })))
                        .mount(&server)
                        .await;
                    Mock::given(method("POST"))
                        .and(body_partial_json(
                            serde_json::json!({"method": "getLedgerEntries"}),
                        ))
                        .respond_with(HoldThenReply {
                            hit: Arc::clone(&hit),
                            release: Mutex::new(Some(release_rx)),
                            reply: ResponseTemplate::new(200).set_body_json(serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": 2,
                                "result": {"entries": [], "latestLedger": 1000},
                            })),
                        })
                        .mount(&server)
                        .await;
                }
            }
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let send_by = if matches!(case, FailureCase::EndpointIdentityElapsed) {
                tokio::time::Instant::now()
            } else {
                tokio::time::Instant::now() + Duration::from_secs(5)
            };
            let paused = matches!(case, FailureCase::SignatureBindingElapsed);
            let advancer = paused.then(|| {
                let hit = Arc::clone(&hit);
                tokio::spawn(async move {
                    hit.notified().await;
                    tokio::time::pause();
                    tokio::time::advance(Duration::from_secs(10)).await;
                    let _ = release_tx.send(());
                })
            });

            let err = submit_transaction_and_wait_sent_by(
                &client,
                &signed_xdr,
                send_by,
                Duration::from_secs(30),
                TESTNET_PASSPHRASE,
                None,
                Some(&recorder),
                Some(&exposure),
            )
            .await
            .unwrap_err();
            if let Some(task) = advancer {
                task.await.unwrap();
            }
            if paused {
                tokio::time::resume();
            }

            let expected_outcome_code = match case {
                FailureCase::EndpointIdentityError => {
                    assert!(
                        matches!(&err, SentByError::Failed(w) if w.code() == "network.rpc_credential_refused"),
                        "{err:?}"
                    );
                    "network.rpc_credential_refused"
                }
                FailureCase::EndpointIdentityElapsed => {
                    assert!(
                        matches!(
                            &err,
                            SentByError::Elapsed {
                                stage: PreSendStage::EndpointIdentity,
                                sent_tx_hash: None,
                            }
                        ),
                        "{err:?}"
                    );
                    "network.rpc_timeout"
                }
                FailureCase::SignatureBindingError => {
                    assert!(
                        matches!(&err, SentByError::Failed(w) if w.code() == "network.account_not_found"),
                        "{err:?}"
                    );
                    "network.account_not_found"
                }
                FailureCase::SignatureBindingElapsed => {
                    assert!(
                        matches!(
                            &err,
                            SentByError::Elapsed {
                                stage: PreSendStage::SignatureBinding,
                                sent_tx_hash: None,
                            }
                        ),
                        "{err:?}"
                    );
                    "network.rpc_timeout"
                }
            };

            let recorded_outcomes = recorder.outcomes.lock().unwrap().clone();
            assert!(
                matches!(
                    recorded_outcomes.as_slice(),
                    [SubmissionOutcome::Rejected { code, .. }] if code == expected_outcome_code
                ),
                "idx={idx}: {recorded_outcomes:?}"
            );
            let receipt = receipts.get(&envelope_hash).unwrap().unwrap();
            assert_eq!(receipt.tx_hash, tx_hash);
            assert_eq!(receipt.status, ReceiptStatus::Pending);
            assert!(receipt.submitted);
            assert!(receipt.approval_consumed);
            assert_eq!(
                receipt.recorded_at_ledger,
                if with_capability { 777 } else { 0 }
            );
            assert!(matches!(
                try_value_action_settlement(&audit.lock().unwrap(), &envelope_hash).unwrap(),
                ValueActionSettlement::Owed(_)
            ));
            let kinds: Vec<EventKind> = verified_audit_entries(&audit)
                .into_iter()
                .filter(|row| row.envelope_hash.as_deref() == Some(envelope_hash.as_str()))
                .map(|row| row.event_kind)
                .collect();
            assert_eq!(kinds.len(), 1);
            assert!(matches!(kinds[0], EventKind::ValueActionPending { .. }));
            assert!(
                window
                    .pending_reservations(&profile)
                    .unwrap()
                    .iter()
                    .any(|r| r.id == envelope_hash)
            );
            if bound {
                let intents = window.signed_intents("intent", &profile).unwrap();
                assert_eq!(intents.len(), 1);
                assert_eq!(intents[0].status, "authorization exposed, submission bound");
            }
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(matches!(
                &inbox.get(&approval_nonce).unwrap().kind,
                ApprovalKind::Consumed {
                    tx_hash: consumed,
                    outcome: ConsumedOutcome::Unknown,
                    ..
                } if consumed == &tx_hash
            ));
        }

        // If pre_send_bound refuses during read-failure retention, outcome is not called redundantly.
        {
            struct RefusingBoundRecorder {
                outcomes: Mutex<Vec<SubmissionOutcome>>,
            }
            #[async_trait::async_trait]
            impl SubmissionRecorder for RefusingBoundRecorder {
                async fn pre_send_bound(
                    &self,
                    _intent: &SubmissionIntent,
                    _binding: &crate::IntentBinding<'_>,
                ) -> Result<(), WalletError> {
                    Err(WalletError::Submission(
                        SubmissionError::RecordUnavailable {
                            detail: "refused".to_owned(),
                        },
                    ))
                }
                async fn pre_send(&self, _intent: &SubmissionIntent) -> Result<(), WalletError> {
                    Ok(())
                }
                async fn outcome(&self, _intent: &SubmissionIntent, outcome: &SubmissionOutcome) {
                    self.outcomes.lock().unwrap().push(outcome.clone());
                }
            }
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let exposure = crate::IntentProof::new(None, plan).expose();
            let xdr = envelope.to_xdr_base64(Limits::none()).unwrap();
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(body_partial_json(
                    serde_json::json!({"method": "getNetwork"}),
                ))
                .respond_with(ResponseTemplate::new(401))
                .mount(&server)
                .await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let spy = RefusingBoundRecorder {
                outcomes: Mutex::new(Vec::new()),
            };
            let err = submit_transaction_and_wait_sent_by(
                &client,
                &xdr,
                tokio::time::Instant::now() + Duration::from_secs(5),
                Duration::from_secs(30),
                TESTNET_PASSPHRASE,
                None,
                Some(&spy),
                Some(&exposure),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, SentByError::Failed(w) if w.code() == "network.rpc_credential_refused")
            );
            assert!(spy.outcomes.lock().unwrap().is_empty());
        }
    }

    // ── The authorized submission ─────────────────────────────────────────────

    #[cfg(feature = "mainnet-write")]
    mod authorized {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        use serde_json::json;
        use serial_test::serial;
        use stellar_agent_core::policy::v1::criteria::state_store::WindowEntry;
        use stellar_agent_core::profile::receipt::ReceiptStatus;
        use stellar_agent_test_support::SubmissionEchoResponder;
        use stellar_agent_test_support::signed_envelope::{
            SignedTestEnvelope, TESTNET_PASSPHRASE, get_network_result,
        };
        use stellar_agent_test_support::timing::Stamp;
        use wiremock::matchers::{body_partial_json, method};
        use wiremock::{Mock, MockServer};

        use super::*;
        use crate::checked::authorization::MainnetTxSignAuthorization;
        use crate::checked::fixtures::{self, LedgerFixture, SEQUENCE, SIGNER_SEED, TTL_MS};
        use crate::policy_state::DomainBinding;
        use crate::submission_record::WalletSubmissionRecorder;

        const NOW: u64 = 1_800_000_000_000;

        #[test]
        #[serial(clock)]
        #[serial]
        fn detaching_restriction_retains_lease_after_grant_drop() {
            use stellar_agent_core::protected::toolset_grant::{
                ToolsetGrantEvidence, ToolsetGrantFacts,
            };
            struct Lease(
                Arc<AtomicUsize>,
                stellar_agent_core::profile::ProtectionRequirements,
            );
            impl Drop for Lease {
                fn drop(&mut self) {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
            }
            impl ToolsetGrantEvidence for Lease {
                fn facts(&self) -> ToolsetGrantFacts<'_> {
                    panic!("detachment must not inspect evidence")
                }
                fn requirements(&self) -> stellar_agent_core::profile::ProtectionRequirements {
                    self.1
                }
            }
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let fx = LedgerFixture::new("detach-lease", NOW);
            let envelope = fixtures::unsigned_envelope();
            let mut auth = fx.mint(
                fixtures::tx_binding(envelope.envelope_xdr(), envelope.tx_hash_hex()),
                &[],
                None,
                "detach",
            );
            let drops = Arc::new(AtomicUsize::new(0));
            auth.payload._restriction = Some(crate::checked::restriction::ToolsetRestriction::new(
                Box::new(Lease(
                    Arc::clone(&drops),
                    fx.profile.protection_requirements(),
                )),
            ));
            let (grant, lease) = MainnetSubmitGrant::Tx(auth).detach_restriction();
            assert!(lease.is_some());
            let MainnetSubmitGrant::Tx(ref auth) = grant;
            assert!(auth.payload._restriction.is_none());
            drop(grant);
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            drop(lease);
            assert_eq!(drops.load(Ordering::SeqCst), 1);
        }

        const OTHER_SEED: [u8; 32] = [0x3b; 32];
        const TIMEOUT: Duration = Duration::from_secs(10);

        /// The proof field a [`CountingRecorder`] changes after the real
        /// consumption.
        #[derive(Clone, Copy)]
        enum Tamper {
            EnvelopeHash,
            ContentDigest,
            AuthorizationId,
        }

        /// The fixture's wallet recorder, counting the calls of each kind and
        /// optionally changing one field of the proof it returns.
        struct CountingRecorder<'a> {
            inner: WalletSubmissionRecorder<'a>,
            tamper: Option<Tamper>,
            pre_sends: AtomicUsize,
            consumes: AtomicUsize,
            outcomes: Mutex<Vec<&'static str>>,
            /// How long the consumption takes after the real one.
            consume_delay: Duration,
            /// The send-by instant of every intent the consumption saw.
            send_bys: Mutex<Vec<Option<u64>>>,
            /// When the first consumption returned its proof; the send
            /// deadline is armed after it with no await between.
            consumed_at: Stamp,
            /// When the first outcome report started.
            reported_at: Stamp,
        }

        impl<'a> CountingRecorder<'a> {
            fn new(inner: WalletSubmissionRecorder<'a>, tamper: Option<Tamper>) -> Self {
                Self {
                    inner,
                    tamper,
                    pre_sends: AtomicUsize::new(0),
                    consumes: AtomicUsize::new(0),
                    outcomes: Mutex::new(Vec::new()),
                    consume_delay: Duration::ZERO,
                    send_bys: Mutex::new(Vec::new()),
                    consumed_at: Stamp::default(),
                    reported_at: Stamp::default(),
                }
            }

            /// The span from the consumption's return to the first outcome
            /// report: the send, the confirmation, and the witness wait the
            /// send deadline bounds, without the reads and records around
            /// them.
            fn deadline_span(&self) -> Duration {
                self.reported_at.get("the outcome report") - self.consumed_at.get("the consumption")
            }

            fn send_bys(&self) -> Vec<Option<u64>> {
                self.send_bys.lock().unwrap().clone()
            }

            fn consumes(&self) -> usize {
                self.consumes.load(Ordering::SeqCst)
            }

            fn pre_sends(&self) -> usize {
                self.pre_sends.load(Ordering::SeqCst)
            }

            fn outcomes(&self) -> Vec<&'static str> {
                self.outcomes.lock().unwrap().clone()
            }
        }

        #[async_trait::async_trait]
        impl SubmissionRecorder for CountingRecorder<'_> {
            async fn pre_send(&self, intent: &SubmissionIntent) -> Result<(), WalletError> {
                self.pre_sends.fetch_add(1, Ordering::SeqCst);
                self.inner.pre_send(intent).await
            }

            async fn pre_send_authorized(
                &self,
                intent: &SubmissionIntent,
                grant: crate::RecorderSubmitGrant,
            ) -> Result<AuthorizationConsumed, WalletError> {
                self.consumes.fetch_add(1, Ordering::SeqCst);
                self.send_bys.lock().unwrap().push(intent.send_by_ms);
                let proof = self.inner.pre_send_authorized(intent, grant).await?;
                tokio::time::sleep(self.consume_delay).await;
                let mut envelope_hash = *proof.envelope_hash();
                let mut content_digest = *proof.content_digest();
                let mut id = *proof.authorization_id().as_bytes();
                self.consumed_at.mark();
                match self.tamper {
                    None => return Ok(proof),
                    Some(Tamper::EnvelopeHash) => envelope_hash[0] ^= 1,
                    Some(Tamper::ContentDigest) => content_digest[0] ^= 1,
                    Some(Tamper::AuthorizationId) => id[0] ^= 1,
                }
                Ok(AuthorizationConsumed::new(
                    envelope_hash,
                    content_digest,
                    crate::checked::AuthorizationId::from_bytes(id),
                ))
            }

            async fn outcome(&self, intent: &SubmissionIntent, outcome: &SubmissionOutcome) {
                self.reported_at.mark();
                self.outcomes.lock().unwrap().push(match outcome {
                    SubmissionOutcome::Success { .. } => "success",
                    SubmissionOutcome::OnChainFailed { .. } => "on_chain_failed",
                    SubmissionOutcome::Rejected { .. } => "rejected",
                    SubmissionOutcome::Timeout { .. } => "timeout",
                    SubmissionOutcome::TransportAfterSend { .. } => "transport_after_send",
                    SubmissionOutcome::NotSent { .. } => "not_sent",
                });
                self.inner.outcome(intent, outcome).await;
            }
        }

        /// The `txBadSeq` result a `FAILED` answer of the primary carries.
        const BAD_SEQ_RESULT_XDR: &str = "AAAAAAAAAGT////7AAAAAA==";

        /// A base64 `TransactionResult` carrying `result`.
        fn result_xdr(result: TransactionResultResult) -> String {
            use stellar_xdr::{Limits, TransactionResultExt, WriteXdr};
            TransactionResult {
                fee_charged: 0,
                result,
                ext: TransactionResultExt::V0,
            }
            .to_xdr_base64(Limits::none())
            .unwrap()
        }

        /// A `getTransaction` answer for `envelope` with `status`, carrying
        /// `result` as its result XDR.
        fn transaction_answer(
            envelope: &SignedTestEnvelope,
            status: &str,
            result: Option<&str>,
        ) -> serde_json::Value {
            json!({
                "status": status,
                "txHash": envelope.tx_hash_hex(),
                "ledger": 4567,
                "createdAt": "1700000000",
                "envelopeXdr": null,
                "resultXdr": result,
                "resultMetaXdr": null
            })
        }

        /// Mounts the endpoint for `envelope`: it reports `passphrase`, the
        /// envelope's signer sets, `sends` accepted sends, and the
        /// transaction's success.
        async fn mount(
            server: &MockServer,
            envelope: &SignedTestEnvelope,
            passphrase: &str,
            sends: u64,
        ) {
            mount_answers(
                server,
                envelope,
                passphrase,
                sends,
                json!({
                    "hash": envelope.tx_hash_hex(),
                    "status": "PENDING",
                    "latestLedger": 1000,
                    "latestLedgerCloseTime": "1699999999"
                }),
                transaction_answer(envelope, "SUCCESS", None),
            )
            .await;
        }

        /// Mounts the endpoint for `envelope`: it reports `passphrase` and the
        /// envelope's signer sets, answers `sends` sends with `send`, and
        /// answers every `getTransaction` with `poll`.
        async fn mount_answers(
            server: &MockServer,
            envelope: &SignedTestEnvelope,
            passphrase: &str,
            sends: u64,
            send: serde_json::Value,
            poll: serde_json::Value,
        ) {
            for (rpc_method, result) in [
                ("getNetwork", get_network_result(passphrase)),
                ("getLedgerEntries", envelope.ledger_entries_result()),
            ] {
                Mock::given(method("POST"))
                    .and(body_partial_json(json!({ "method": rpc_method })))
                    .respond_with(SubmissionEchoResponder::new(result, MAINNET_PASSPHRASE))
                    .mount(server)
                    .await;
            }
            Mock::given(method("POST"))
                .and(body_partial_json(json!({ "method": "sendTransaction" })))
                .respond_with(SubmissionEchoResponder::new(send, MAINNET_PASSPHRASE))
                .expect(sends)
                .named("sendTransaction")
                .mount(server)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({ "method": "getTransaction" })))
                .respond_with(SubmissionEchoResponder::new(poll, MAINNET_PASSPHRASE))
                .mount(server)
                .await;
        }

        /// A mock oracle reporting the mainnet passphrase and answering every
        /// `getTransaction` with `answer`, and a client of it.
        async fn oracle_answering(answer: serde_json::Value) -> (MockServer, StellarRpcClient) {
            oracle_reporting(MAINNET_PASSPHRASE, Duration::ZERO, answer, Duration::ZERO).await
        }

        /// A mock oracle reporting `passphrase` after `identity_delay` and
        /// answering every `getTransaction` with `answer` after `delay`, and a
        /// client of it.
        async fn oracle_reporting(
            passphrase: &str,
            identity_delay: Duration,
            answer: serde_json::Value,
            delay: Duration,
        ) -> (MockServer, StellarRpcClient) {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({ "method": "getNetwork" })))
                .respond_with(DelayedResponder {
                    inner: SubmissionEchoResponder::new(
                        get_network_result(passphrase),
                        MAINNET_PASSPHRASE,
                    ),
                    delay: identity_delay,
                })
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({ "method": "getTransaction" })))
                .respond_with(DelayedResponder {
                    inner: SubmissionEchoResponder::new(answer, MAINNET_PASSPHRASE),
                    delay,
                })
                .mount(&server)
                .await;
            let client = oracle_client(&server);
            (server, client)
        }

        /// The signed oracle host of [`LedgerFixture::with_oracle`].
        const ORACLE_URL: &str = "https://oracle.example.invalid";

        /// A client at the signed oracle host whose requests reach `server`.
        fn oracle_client(server: &MockServer) -> StellarRpcClient {
            client_at(ORACLE_URL, server)
        }

        /// A client whose endpoint identity is `url` and whose requests reach
        /// `server`, so distinct logical hosts reach local mocks.
        fn client_at(url: &str, server: &MockServer) -> StellarRpcClient {
            StellarRpcClient::with_test_transport(url, &server.uri()).unwrap()
        }

        /// Answers as `inner` does, after `delay`.
        struct DelayedResponder {
            inner: SubmissionEchoResponder,
            delay: Duration,
        }

        impl wiremock::Respond for DelayedResponder {
            fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
                wiremock::Respond::respond(&self.inner, request).set_delay(self.delay)
            }
        }

        /// How far past its deadline a deadline test's outcome report may
        /// start: the wake-up at the deadline, never a second wait.
        const SLACK: Duration = Duration::from_millis(1500);

        /// The JSON-RPC methods `server` was asked, in order.
        async fn methods_asked(server: &MockServer) -> Vec<String> {
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .map(|request| {
                    serde_json::from_slice::<serde_json::Value>(&request.body).unwrap()["method"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect()
        }

        /// The number of requests `server` received.
        async fn requests(server: &MockServer) -> usize {
            server.received_requests().await.unwrap().len()
        }

        /// A mainnet ledger fixture, a mock endpoint, a client of it, and the
        /// signed envelope a grant is minted over.
        struct Case {
            fx: LedgerFixture,
            server: MockServer,
            client: StellarRpcClient,
            envelope: SignedTestEnvelope,
            holds: Vec<WindowEntry>,
        }

        impl Case {
            async fn new(label: &str) -> Self {
                let fx = LedgerFixture::with_oracle(label, NOW);
                let envelope = fixtures::signed_envelope();
                Self::with_fixture(fx, envelope).await
            }

            async fn with_envelope(label: &str, envelope: SignedTestEnvelope) -> Self {
                Self::with_fixture(LedgerFixture::with_oracle(label, NOW), envelope).await
            }

            /// The primary is the profile's logical HTTPS host, routed to a
            /// local mock; an oracle is another logical host. Two loopback
            /// ports are one provider host under the provider rules.
            async fn with_fixture(fx: LedgerFixture, envelope: SignedTestEnvelope) -> Self {
                let server = MockServer::start().await;
                let client = client_at("https://rpc.example.invalid", &server);
                let holds = vec![fixtures::hold(&fx.name, NOW, 100)];
                Self {
                    fx,
                    server,
                    client,
                    envelope,
                    holds,
                }
            }

            /// The binding of the approved unsigned envelope, after `edit`.
            fn binding(&self, edit: impl FnOnce(&mut DomainBinding)) -> DomainBinding {
                let unsigned = fixtures::unsigned_envelope();
                let mut binding =
                    fixtures::tx_binding(unsigned.envelope_xdr(), unsigned.tx_hash_hex());
                edit(&mut binding);
                binding
            }

            /// A grant minted for this client's endpoint.
            fn grant(&self) -> MainnetTxSignAuthorization {
                self.grant_for(self.endpoint(), self.binding(|_| {}))
            }

            fn grant_for(
                &self,
                endpoint: (String, u64),
                binding: DomainBinding,
            ) -> MainnetTxSignAuthorization {
                self.fx
                    .mint(binding, &self.holds, Some(endpoint), "approval-1")
            }

            fn endpoint(&self) -> (String, u64) {
                (self.client.url.authority(), self.client.id())
            }

            fn recorder(&self, tamper: Option<Tamper>) -> CountingRecorder<'_> {
                CountingRecorder::new(
                    self.fx
                        .recorder(self.holds.clone(), Some(Arc::clone(&self.fx.writer))),
                    tamper,
                )
            }

            async fn submit_with(
                &self,
                client: &StellarRpcClient,
                passphrase: &str,
                consumer: CheckedConsumer,
                recorder: &CountingRecorder<'_>,
                authorization: MainnetTxSignAuthorization,
            ) -> Result<SubmissionResult, AuthorizedPathError> {
                authorized_submission(
                    client,
                    None,
                    self.envelope.envelope_xdr(),
                    TIMEOUT,
                    passphrase,
                    None,
                    recorder,
                    consumer,
                    MainnetSubmitGrant::Tx(authorization),
                )
                .await
            }

            async fn submit(
                &self,
                recorder: &CountingRecorder<'_>,
                authorization: MainnetTxSignAuthorization,
            ) -> Result<SubmissionResult, AuthorizedPathError> {
                self.submit_with(
                    &self.client,
                    MAINNET_PASSPHRASE,
                    CheckedConsumer::CliPay,
                    recorder,
                    authorization,
                )
                .await
            }

            /// Submits under a fresh grant through the public entry point,
            /// with `oracle` as the witness of negative answers.
            async fn submit_witnessed(
                &self,
                recorder: &CountingRecorder<'_>,
                oracle: Option<&StellarRpcClient>,
            ) -> Result<SubmissionResult, WalletError> {
                self.submit_witnessed_within(recorder, oracle, TIMEOUT)
                    .await
            }

            /// [`Self::submit_witnessed`] with `timeout` as the submission
            /// deadline.
            async fn submit_witnessed_within(
                &self,
                recorder: &CountingRecorder<'_>,
                oracle: Option<&StellarRpcClient>,
                timeout: Duration,
            ) -> Result<SubmissionResult, WalletError> {
                submit_authorized_transaction_and_wait(
                    &self.client,
                    oracle,
                    self.envelope.envelope_xdr(),
                    timeout,
                    MAINNET_PASSPHRASE,
                    None,
                    recorder,
                    CheckedConsumer::CliPay,
                    MainnetSubmitGrant::Tx(self.grant()),
                )
                .await
            }

            /// The envelope hash the submission is recorded under.
            fn envelope_hash(&self) -> String {
                envelope_hash_hex(self.envelope.envelope_xdr())
            }

            /// Whether the window still holds the submission's reservation.
            fn reservation_is_open(&self) -> bool {
                let id = self.envelope_hash();
                self.fx
                    .window
                    .pending_reservations(&self.fx.profile)
                    .unwrap()
                    .iter()
                    .any(|reservation| reservation.id == id)
            }

            /// The status the submission's receipt records.
            fn receipt_status(&self) -> ReceiptStatus {
                self.fx
                    .receipts
                    .get(&self.envelope_hash())
                    .unwrap()
                    .expect("the submission's receipt exists")
                    .status
            }
        }

        /// Asserts that a submission whose negative answer nothing confirmed
        /// stands: the call returned the timeout shape for the local hash,
        /// the recorder saw one unknown outcome, the reservation and the
        /// pending receipt stand, and no failed row was written.
        fn assert_submission_stands(
            case: &Case,
            recorder: &CountingRecorder<'_>,
            result: Result<SubmissionResult, WalletError>,
        ) {
            let error = result.expect_err("an unresolved submission");
            assert_eq!(error.signed_request().unwrap().tx_hash, None);
            match error.inner() {
                WalletError::Submission(SubmissionError::TxTimeout { tx_hash, .. }) => {
                    assert_eq!(tx_hash, &case.envelope.tx_hash_hex());
                }
                other => panic!("expected the timeout shape, got {other:?}"),
            }
            assert_eq!(recorder.outcomes(), ["transport_after_send"]);
            assert!(case.reservation_is_open(), "the reservation stands");
            assert_eq!(case.receipt_status(), ReceiptStatus::Pending);
            assert_eq!(
                case.fx.audit_kinds(),
                ["value_action_pending"],
                "no row settles the submission"
            );
        }

        fn refused(result: Result<SubmissionResult, AuthorizedPathError>) -> CheckedPrecondition {
            match result {
                Err(AuthorizedPathError::Refused(precondition)) => precondition,
                other => panic!("expected a refusal, got {other:?}"),
            }
        }

        /// Asserts that a refused submission sent nothing and never entered
        /// the consumption, and that the grant's record stays open.
        fn assert_not_consumed(
            case: &Case,
            recorder: &CountingRecorder<'_>,
            id: crate::checked::AuthorizationId,
        ) {
            assert_eq!(recorder.consumes(), 0, "the consumption is not entered");
            assert_eq!(recorder.pre_sends(), 0);
            assert!(case.fx.is_open(id), "the record stays open");
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        #[cfg(feature = "test-hooks")]
        async fn shared_presend_authorized_append_failure_prevents_send() {
            use crate::submission_record::FAIL_PENDING_ROW_APPEND;
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            struct Reset;
            impl Drop for Reset {
                fn drop(&mut self) {
                    FAIL_PENDING_ROW_APPEND.store(false, Ordering::Release);
                }
            }
            let _reset = Reset;
            for entries in [false, true] {
                let mut case = Case::new("submit-shared-append").await;
                if !entries {
                    case.holds.clear();
                }
                mount(&case.server, &case.envelope, MAINNET_PASSPHRASE, 0).await;
                let recorder = case.recorder(None);
                let grant = case.grant();
                let id = grant.id();
                FAIL_PENDING_ROW_APPEND.store(true, Ordering::Release);
                let error = submit_authorized_transaction_and_wait(
                    &case.client,
                    None,
                    case.envelope.envelope_xdr(),
                    TIMEOUT,
                    MAINNET_PASSPHRASE,
                    None,
                    &recorder,
                    CheckedConsumer::CliPay,
                    MainnetSubmitGrant::Tx(grant),
                )
                .await
                .unwrap_err();
                assert_eq!(error.code(), "submission.record_unavailable");
                assert_eq!(
                    recorder.consumes(),
                    1,
                    "the real authorized recorder is entered"
                );
                assert!(recorder.outcomes().is_empty());
                assert!(case.fx.is_open(id));
                assert!(!case.reservation_is_open());
                assert!(
                    case.fx
                        .receipts
                        .get(&crate::checked::digest::envelope_hash_hex(
                            case.envelope.envelope_xdr()
                        ))
                        .unwrap()
                        .is_none()
                );
                assert_eq!(
                    methods_asked(&case.server).await,
                    ["getNetwork", "getLedgerEntries"]
                );
                case.server.verify().await;
            }
        }

        /// The valid grant is consumed once and the envelope sent once.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_valid_grant_sends_once() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let case = Case::new("submit-valid").await;
            mount(&case.server, &case.envelope, MAINNET_PASSPHRASE, 1).await;
            let recorder = case.recorder(None);
            let authorization = case.grant();
            let id = authorization.id();

            let result = submit_authorized_transaction_and_wait(
                &case.client,
                None,
                case.envelope.envelope_xdr(),
                TIMEOUT,
                MAINNET_PASSPHRASE,
                None,
                &recorder,
                CheckedConsumer::CliPay,
                MainnetSubmitGrant::Tx(authorization),
            )
            .await
            .expect("a valid grant submits");

            assert_eq!(result.tx_hash, case.envelope.tx_hash_hex());
            assert_eq!(recorder.consumes(), 1);
            assert_eq!(
                recorder.pre_sends(),
                0,
                "the ungranted record step is not used"
            );
            assert_eq!(recorder.outcomes(), ["success"]);
            assert!(!case.fx.is_open(id), "the record is used");
            assert!(
                case.reservation_is_open(),
                "a reported success keeps the reservation as possible spending"
            );
            assert_eq!(
                case.fx.audit_kinds(),
                ["value_action_pending"],
                "a reported success writes no submitted row"
            );
            case.server.verify().await;
        }

        /// A send whose answer is lost is resent with the same bytes, and the
        /// grant is consumed once for both sends.
        #[cfg(feature = "test-hooks")]
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_resent_envelope_is_consumed_once() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            struct Lost;
            impl Drop for Lost {
                fn drop(&mut self) {
                    lose_send_answers_on_this_thread(0);
                }
            }

            let case = Case::new("submit-resend").await;
            mount(&case.server, &case.envelope, MAINNET_PASSPHRASE, 2).await;
            let recorder = case.recorder(None);
            let authorization = case.grant();

            let _lost = Lost;
            lose_send_answers_on_this_thread(1);
            case.submit(&recorder, authorization)
                .await
                .expect("the resend confirms");

            assert_eq!(recorder.consumes(), 1, "one consumption for both sends");
            assert_eq!(recorder.outcomes(), ["success"]);
            case.server.verify().await;
        }

        /// A grant for another client of the same endpoint is refused before
        /// any request.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_grant_for_another_client_is_refused_before_any_request() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let case = Case::new("submit-client").await;
            mount(&case.server, &case.envelope, MAINNET_PASSPHRASE, 0).await;
            let recorder = case.recorder(None);
            let other = client_at(case.client.url(), &case.server);
            let authorization =
                case.grant_for((other.url.authority(), other.id()), case.binding(|_| {}));
            let id = authorization.id();

            assert_eq!(
                refused(case.submit(&recorder, authorization).await),
                CheckedPrecondition::EndpointClient
            );
            assert_eq!(requests(&case.server).await, 0);
            assert_not_consumed(&case, &recorder, id);
        }

        /// A grant for another endpoint authority is refused before any
        /// request.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_grant_for_another_authority_is_refused_before_any_request() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let case = Case::new("submit-authority").await;
            mount(&case.server, &case.envelope, MAINNET_PASSPHRASE, 0).await;
            let recorder = case.recorder(None);
            let authorization = case.grant_for(
                ("https://rpc.other.example".to_owned(), case.client.id()),
                case.binding(|_| {}),
            );
            let id = authorization.id();

            assert_eq!(
                refused(case.submit(&recorder, authorization).await),
                CheckedPrecondition::EndpointAuthority
            );
            assert_eq!(requests(&case.server).await, 0);
            assert_not_consumed(&case, &recorder, id);
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_grant_on_testnet_is_refused_before_any_request() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let case = Case::new("submit-testnet").await;
            mount(&case.server, &case.envelope, MAINNET_PASSPHRASE, 0).await;
            let recorder = case.recorder(None);
            let authorization = case.grant();
            let id = authorization.id();

            assert_eq!(
                refused(
                    case.submit_with(
                        &case.client,
                        TESTNET_PASSPHRASE,
                        CheckedConsumer::CliPay,
                        &recorder,
                        authorization,
                    )
                    .await
                ),
                CheckedPrecondition::ChainNotMainnet
            );
            assert_eq!(requests(&case.server).await, 0);
            assert_not_consumed(&case, &recorder, id);
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn another_consumer_is_refused_before_any_request() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let case = Case::new("submit-consumer").await;
            mount(&case.server, &case.envelope, MAINNET_PASSPHRASE, 0).await;
            let recorder = case.recorder(None);
            let authorization = case.grant();
            let id = authorization.id();

            assert_eq!(
                refused(
                    case.submit_with(
                        &case.client,
                        MAINNET_PASSPHRASE,
                        CheckedConsumer::McpPay,
                        &recorder,
                        authorization,
                    )
                    .await
                ),
                CheckedPrecondition::ConsumerMismatch
            );
            assert_eq!(requests(&case.server).await, 0);
            assert_not_consumed(&case, &recorder, id);
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn an_expired_grant_is_refused_before_any_request() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let case = Case::new("submit-expired").await;
            mount(&case.server, &case.envelope, MAINNET_PASSPHRASE, 0).await;
            let recorder = case.recorder(None);
            let authorization = case.grant();
            case.fx.clock.set(NOW + TTL_MS);

            assert_eq!(
                refused(case.submit(&recorder, authorization).await),
                CheckedPrecondition::Expired
            );
            assert_eq!(requests(&case.server).await, 0);
            assert_eq!(recorder.consumes(), 0, "the consumption is not entered");
            assert_eq!(recorder.pre_sends(), 0);
        }

        /// An endpoint that reports another network is refused after the
        /// probe and before any send.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn an_endpoint_on_another_network_is_refused_before_the_send() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let case = Case::new("submit-probe").await;
            mount(&case.server, &case.envelope, TESTNET_PASSPHRASE, 0).await;
            let recorder = case.recorder(None);
            let authorization = case.grant();
            let id = authorization.id();

            let result = case.submit(&recorder, authorization).await;
            match result {
                Err(AuthorizedPathError::Wallet(error)) => {
                    assert_eq!(error.code(), "network.endpoint_network_mismatch");
                }
                other => panic!("expected the endpoint refusal, got {other:?}"),
            }
            assert_not_consumed(&case, &recorder, id);
            case.server.verify().await;
        }

        /// A grant over another transaction hash is refused before the send.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn another_transaction_hash_is_refused_before_the_send() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let case = Case::new("submit-hash").await;
            mount(&case.server, &case.envelope, MAINNET_PASSPHRASE, 0).await;
            let recorder = case.recorder(None);
            let authorization = case.grant_for(
                case.endpoint(),
                case.binding(|binding| {
                    if let DomainBinding::Transaction { tx_hash, .. } = binding {
                        *tx_hash = [0x22; 32];
                    }
                }),
            );
            let id = authorization.id();

            assert_eq!(
                refused(case.submit(&recorder, authorization).await),
                CheckedPrecondition::TxHash
            );
            assert_not_consumed(&case, &recorder, id);
            case.server.verify().await;
        }

        /// An envelope signed only by another of the source's signers, a
        /// signature the network binding accepts, is refused because the
        /// grant's signer did not sign it.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn an_envelope_without_the_grant_signer_is_refused_before_the_send() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let envelope = SignedTestEnvelope::builder(SIGNER_SEED)
                .network_passphrase(MAINNET_PASSPHRASE)
                .time_bounds(0, NOW / 1000 + 120)
                .sequence(SEQUENCE)
                .sign(OTHER_SEED, MAINNET_PASSPHRASE)
                .ed25519_signer(&fixtures::account(SIGNER_SEED), OTHER_SEED)
                .build();
            let case = Case::with_envelope("submit-signer", envelope).await;
            mount(&case.server, &case.envelope, MAINNET_PASSPHRASE, 0).await;
            let recorder = case.recorder(None);
            let authorization = case.grant();
            let id = authorization.id();

            assert_eq!(
                refused(case.submit(&recorder, authorization).await),
                CheckedPrecondition::SignerKeyMismatch
            );
            assert_not_consumed(&case, &recorder, id);
            case.server.verify().await;
        }

        /// A proof that differs from the submission in one field is refused
        /// before the send, after the consumption. The outcome is recorded as
        /// rejected and the converted reservation stands: the signed bytes
        /// exist outside the wallet and may still apply.
        async fn assert_tampered_proof_refused(
            label: &str,
            tamper: Tamper,
            expected: CheckedPrecondition,
        ) {
            let case = Case::new(label).await;
            mount(&case.server, &case.envelope, MAINNET_PASSPHRASE, 0).await;
            let recorder = case.recorder(Some(tamper));

            let authorization = case.grant();
            let id = authorization.id();
            assert_eq!(
                refused(case.submit(&recorder, authorization).await),
                expected
            );
            assert_eq!(recorder.consumes(), 1);
            assert_eq!(recorder.outcomes(), ["rejected"]);
            case.fx.assert_used_without_holds(id);
            assert_eq!(
                stellar_agent_test_support::rpc_request_count(&case.server, "sendTransaction")
                    .await,
                0,
                "proof mismatch starts no send or retry"
            );
            assert!(
                case.fx
                    .receipts
                    .get(&envelope_hash_hex(case.envelope.envelope_xdr()))
                    .unwrap()
                    .unwrap()
                    .submitted,
                "the shared persistence core completes before proof comparison"
            );
            assert!(
                case.reservation_is_open(),
                "a rejection keeps the converted reservation"
            );
            case.server.verify().await;
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_proof_of_another_envelope_is_refused_before_the_send() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            assert_tampered_proof_refused(
                "submit-proof-envelope",
                Tamper::EnvelopeHash,
                CheckedPrecondition::BindingMismatch,
            )
            .await;
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_proof_of_other_content_is_refused_before_the_send() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            assert_tampered_proof_refused(
                "submit-proof-content",
                Tamper::ContentDigest,
                CheckedPrecondition::ContentDigest,
            )
            .await;
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_proof_of_another_authorization_is_refused_before_the_send() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            assert_tampered_proof_refused(
                "submit-proof-id",
                Tamper::AuthorizationId,
                CheckedPrecondition::UnknownAuthorization,
            )
            .await;
        }

        /// A primary endpoint that reports `FAILED` for a transaction the
        /// oracle reports applied settles nothing: the reservation keeps the
        /// debit and the caller gets the timeout shape.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_failed_confirmation_the_oracle_reports_applied_keeps_the_reservation() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let case = Case::new("submit-failed-oracle-success").await;
            mount_answers(
                &case.server,
                &case.envelope,
                MAINNET_PASSPHRASE,
                1,
                json!({ "hash": case.envelope.tx_hash_hex(), "status": "PENDING",
                    "latestLedger": 1000, "latestLedgerCloseTime": "1699999999" }),
                transaction_answer(&case.envelope, "FAILED", Some(BAD_SEQ_RESULT_XDR)),
            )
            .await;
            let (oracle_server, oracle) =
                oracle_answering(transaction_answer(&case.envelope, "SUCCESS", None)).await;
            let recorder = case.recorder(None);

            let result = case.submit_witnessed(&recorder, Some(&oracle)).await;

            assert_submission_stands(&case, &recorder, result);
            assert_eq!(
                methods_asked(&oracle_server).await,
                ["getNetwork", "getTransaction"],
                "the oracle's identity, then one question"
            );
            case.server.verify().await;
        }

        async fn confirmed_failure(
            result: TransactionResultResult,
        ) -> (WalletError, SignedTestEnvelope) {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let case = Case::new("submit-failed-oracle-failed").await;

            mount_answers(
                &case.server,
                &case.envelope,
                MAINNET_PASSPHRASE,
                1,
                json!({ "hash": case.envelope.tx_hash_hex(), "status": "PENDING",
                    "latestLedger": 1000, "latestLedgerCloseTime": "1699999999" }),
                transaction_answer(&case.envelope, "FAILED", Some(BAD_SEQ_RESULT_XDR)),
            )
            .await;
            let oracle_result = result_xdr(result);
            let (_oracle_server, oracle) = oracle_answering(transaction_answer(
                &case.envelope,
                "FAILED",
                Some(&oracle_result),
            ))
            .await;
            let recorder = case.recorder(None);

            let error = case
                .submit_witnessed(&recorder, Some(&oracle))
                .await
                .expect_err("a confirmed failure is returned");

            assert_eq!(recorder.outcomes(), ["on_chain_failed"]);
            assert!(case.reservation_is_open(), "the reservation stands");
            assert_eq!(case.receipt_status(), ReceiptStatus::Pending);
            assert_eq!(
                case.fx.audit_kinds(),
                ["value_action_pending"],
                "a reported failure writes no failed row"
            );
            let log = std::fs::read_to_string(&case.fx.profile.audit_log_path).unwrap();
            assert!(!log.contains("submission.sequence_number_stale"), "{log}");
            case.server.verify().await;
            (error, case.envelope)
        }

        /// The oracle's own `FAILED` is returned under the code of the
        /// oracle's result, and the submission stands: a reported failure does
        /// not release possible spending and writes no failed row.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_failed_confirmation_the_oracle_confirms_returns_the_oracle_code_and_stands() {
            let (error, _) = confirmed_failure(TransactionResultResult::TxInsufficientFee).await;
            assert_eq!(error.code(), "ledger.op_failed", "the oracle's code");
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_missing_trustline_confirmed_by_the_oracle_names_the_destination_and_asset() {
            let result = TransactionResultResult::TxFailed(
                vec![failed_result_tests::payment(PaymentResult::NoTrust)]
                    .try_into()
                    .unwrap(),
            );
            let (error, envelope) = confirmed_failure(result).await;
            let destination = redact_strkey_first5_last5(envelope.destination());
            assert_eq!(
                error.inner().to_string(),
                format!("account '{destination}' is missing a trustline for asset 'XLM'")
            );
        }

        /// Submits under a grant of `fx` whose primary answers `FAILED` and
        /// whose oracle would confirm it, and asserts that the oracle receives
        /// no request and the submission stands.
        async fn assert_oracle_outside_the_scope(fx: LedgerFixture) {
            let case = Case::with_fixture(fx, fixtures::signed_envelope()).await;
            mount_answers(
                &case.server,
                &case.envelope,
                MAINNET_PASSPHRASE,
                1,
                json!({ "hash": case.envelope.tx_hash_hex(), "status": "PENDING",
                    "latestLedger": 1000, "latestLedgerCloseTime": "1699999999" }),
                transaction_answer(&case.envelope, "FAILED", Some(BAD_SEQ_RESULT_XDR)),
            )
            .await;
            let oracle_result = result_xdr(TransactionResultResult::TxInsufficientFee);
            let (oracle_server, oracle) = oracle_answering(transaction_answer(
                &case.envelope,
                "FAILED",
                Some(&oracle_result),
            ))
            .await;
            let recorder = case.recorder(None);
            let result = case.submit_witnessed(&recorder, Some(&oracle)).await;
            assert_submission_stands(&case, &recorder, result);
            assert_eq!(requests(&oracle_server).await, 0);
            case.server.verify().await;
        }

        /// A grant without a signed oracle scope confirms nothing, and its
        /// oracle receives no request.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_failed_confirmation_without_an_oracle_scope_asks_no_oracle() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            assert_oracle_outside_the_scope(LedgerFixture::new("submit-oracle-unscoped", NOW))
                .await;
        }

        /// An oracle at the signed host whose provider record names the
        /// primary's operator fails the profile's provider rules, confirms
        /// nothing, and receives no request.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_failed_confirmation_through_a_refused_oracle_provider_asks_no_oracle() {
            use stellar_agent_core::profile::schema::{PrimaryProviderRecord, ProviderRecord};
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            assert_oracle_outside_the_scope(LedgerFixture::with_profile(
                "submit-oracle-operator",
                NOW,
                |b| {
                    b.rpc_url("https://rpc.example.invalid")
                        .primary_provider(PrimaryProviderRecord::new(
                            "Fixture operator",
                            "rpc.example.invalid",
                        ))
                        .oracle_provider_url(url::Url::parse(ORACLE_URL).unwrap())
                        .oracle_provider(ProviderRecord::new(
                            "Fixture operator",
                            "oracle.example.invalid",
                            true,
                        ))
                },
            ))
            .await;
        }

        /// A `FAILED` confirmation with an oracle whose read fails, and with
        /// no oracle at all, settles nothing.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_failed_confirmation_without_an_oracle_answer_keeps_the_reservation() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let oracle_server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({ "method": "getNetwork" })))
                .respond_with(SubmissionEchoResponder::new(
                    get_network_result(MAINNET_PASSPHRASE),
                    MAINNET_PASSPHRASE,
                ))
                .mount(&oracle_server)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({ "method": "getTransaction" })))
                .respond_with(wiremock::ResponseTemplate::new(500))
                .mount(&oracle_server)
                .await;
            let failing_oracle = oracle_client(&oracle_server);
            for (label, oracle) in [
                ("submit-failed-oracle-unreachable", Some(&failing_oracle)),
                ("submit-failed-no-oracle", None),
            ] {
                let case = Case::new(label).await;
                mount_answers(
                    &case.server,
                    &case.envelope,
                    MAINNET_PASSPHRASE,
                    1,
                    json!({ "hash": case.envelope.tx_hash_hex(), "status": "PENDING",
                        "latestLedger": 1000, "latestLedgerCloseTime": "1699999999" }),
                    transaction_answer(&case.envelope, "FAILED", Some(BAD_SEQ_RESULT_XDR)),
                )
                .await;
                let recorder = case.recorder(None);

                let result = case.submit_witnessed(&recorder, oracle).await;

                assert_submission_stands(&case, &recorder, result);
                case.server.verify().await;
            }
            assert_eq!(
                methods_asked(&oracle_server).await,
                ["getNetwork", "getTransaction"],
                "the signed oracle must be contacted and its read failure observed"
            );
        }

        /// An oracle that reports the testnet passphrase confirms nothing: its
        /// `FAILED` for the same hash does not settle the submission, and its
        /// transaction is never asked.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_failed_confirmation_an_oracle_on_another_network_reports_keeps_the_reservation()
        {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let case = Case::new("submit-failed-oracle-testnet").await;
            mount_answers(
                &case.server,
                &case.envelope,
                MAINNET_PASSPHRASE,
                1,
                json!({ "hash": case.envelope.tx_hash_hex(), "status": "PENDING",
                    "latestLedger": 1000, "latestLedgerCloseTime": "1699999999" }),
                transaction_answer(&case.envelope, "FAILED", Some(BAD_SEQ_RESULT_XDR)),
            )
            .await;
            let (oracle_server, oracle) = oracle_reporting(
                TESTNET_PASSPHRASE,
                Duration::ZERO,
                transaction_answer(&case.envelope, "FAILED", Some(BAD_SEQ_RESULT_XDR)),
                Duration::ZERO,
            )
            .await;
            let recorder = case.recorder(None);

            let result = case.submit_witnessed(&recorder, Some(&oracle)).await;

            assert_submission_stands(&case, &recorder, result);
            assert_eq!(methods_asked(&oracle_server).await, ["getNetwork"]);
            case.server.verify().await;
        }

        /// An oracle whose answer arrives after the submission deadline
        /// confirms nothing: the call returns the timeout shape at the
        /// deadline, before the oracle's late `FAILED`, and the reservation
        /// stands.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_failed_confirmation_the_oracle_confirms_after_the_deadline_keeps_the_reservation()
         {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            const DEADLINE: Duration = Duration::from_secs(2);
            const LATE: Duration = Duration::from_secs(30);
            let case = Case::new("submit-failed-oracle-late").await;
            mount_answers(
                &case.server,
                &case.envelope,
                MAINNET_PASSPHRASE,
                1,
                json!({ "hash": case.envelope.tx_hash_hex(), "status": "PENDING",
                    "latestLedger": 1000, "latestLedgerCloseTime": "1699999999" }),
                transaction_answer(&case.envelope, "FAILED", Some(BAD_SEQ_RESULT_XDR)),
            )
            .await;
            let (oracle_server, oracle) = oracle_reporting(
                MAINNET_PASSPHRASE,
                Duration::ZERO,
                transaction_answer(&case.envelope, "FAILED", Some(BAD_SEQ_RESULT_XDR)),
                LATE,
            )
            .await;
            let recorder = case.recorder(None);

            let result = case
                .submit_witnessed_within(&recorder, Some(&oracle), DEADLINE)
                .await;

            let span = recorder.deadline_span();
            assert_submission_stands(&case, &recorder, result);
            assert!(
                span >= DEADLINE,
                "the wait for the oracle lasts until the deadline: {span:?}"
            );
            assert!(
                span < DEADLINE + SLACK,
                "the deadline ends the wait for the oracle: {span:?}"
            );
            assert_eq!(
                methods_asked(&oracle_server).await,
                ["getNetwork", "getTransaction"],
                "the oracle was asked and did not answer in time"
            );
            case.server.verify().await;
        }

        /// An oracle whose identity answer arrives after the submission
        /// deadline confirms nothing: the identity check ends at the
        /// deadline, the call returns the timeout shape, the transaction is
        /// never asked, and the reservation stands.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_failed_confirmation_whose_oracle_identity_answers_after_the_deadline_keeps_the_reservation()
         {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            const DEADLINE: Duration = Duration::from_secs(2);
            const LATE: Duration = Duration::from_secs(30);
            let case = Case::new("submit-failed-oracle-identity-late").await;
            mount_answers(
                &case.server,
                &case.envelope,
                MAINNET_PASSPHRASE,
                1,
                json!({ "hash": case.envelope.tx_hash_hex(), "status": "PENDING",
                    "latestLedger": 1000, "latestLedgerCloseTime": "1699999999" }),
                transaction_answer(&case.envelope, "FAILED", Some(BAD_SEQ_RESULT_XDR)),
            )
            .await;
            let (oracle_server, oracle) = oracle_reporting(
                MAINNET_PASSPHRASE,
                LATE,
                transaction_answer(&case.envelope, "FAILED", Some(BAD_SEQ_RESULT_XDR)),
                Duration::ZERO,
            )
            .await;
            let recorder = case.recorder(None);

            let result = case
                .submit_witnessed_within(&recorder, Some(&oracle), DEADLINE)
                .await;

            let span = recorder.deadline_span();
            assert_submission_stands(&case, &recorder, result);
            assert!(
                span >= DEADLINE,
                "the identity check lasts until the deadline: {span:?}"
            );
            assert!(
                span < DEADLINE + SLACK,
                "the deadline ends the identity check: {span:?}"
            );
            assert_eq!(
                methods_asked(&oracle_server).await,
                ["getNetwork"],
                "an oracle whose identity is unread is not asked about the transaction"
            );
            case.server.verify().await;
        }

        /// A send the primary refuses with a result settles nothing on
        /// mainnet: the reservation and the pending receipt stand, and the
        /// sequence stays held against a second submission.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_refused_send_keeps_the_reservation_and_the_sequence() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let case = Case::new("submit-refused").await;
            let refusal = result_xdr(TransactionResultResult::TxInsufficientFee);
            mount_answers(
                &case.server,
                &case.envelope,
                MAINNET_PASSPHRASE,
                1,
                json!({ "hash": case.envelope.tx_hash_hex(), "status": "ERROR",
                    "latestLedger": 1000, "latestLedgerCloseTime": "1699999999",
                    "errorResultXdr": refusal }),
                transaction_answer(&case.envelope, "SUCCESS", None),
            )
            .await;
            let (oracle_server, oracle) =
                oracle_answering(transaction_answer(&case.envelope, "NOT_FOUND", None)).await;
            let recorder = case.recorder(None);

            let result = case.submit_witnessed(&recorder, Some(&oracle)).await;

            assert_submission_stands(&case, &recorder, result);
            assert_eq!(
                requests(&oracle_server).await,
                0,
                "a refusal has no record an oracle could report"
            );

            let rebuilt = SignedTestEnvelope::builder(SIGNER_SEED)
                .network_passphrase(MAINNET_PASSPHRASE)
                .sequence(SEQUENCE)
                .amount_stroops(7_654_321)
                .build();
            assert_ne!(rebuilt.envelope_xdr(), case.envelope.envelope_xdr());
            match case
                .recorder(None)
                .pre_send(&fixtures::intent(&rebuilt))
                .await
            {
                Err(WalletError::Submission(SubmissionError::TxAlreadySubmitted { hash })) => {
                    assert_eq!(hash, case.envelope.tx_hash_hex());
                }
                other => panic!("the held sequence refuses a second submission: {other:?}"),
            }
            case.server.verify().await;
        }

        /// A signed mainnet envelope of the fixture's source whose deadline
        /// lies `seconds` after the fixture clock, and the binding of its
        /// unsigned form.
        fn envelope_due_in(seconds: u64) -> (SignedTestEnvelope, DomainBinding) {
            let build = |signed: bool| {
                let builder = SignedTestEnvelope::builder(SIGNER_SEED)
                    .network_passphrase(MAINNET_PASSPHRASE)
                    .time_bounds(0, NOW / 1000 + seconds)
                    .sequence(SEQUENCE);
                if signed {
                    builder.build()
                } else {
                    builder.unsigned().build()
                }
            };
            let unsigned = build(false);
            (
                build(true),
                fixtures::tx_binding(unsigned.envelope_xdr(), unsigned.tx_hash_hex()),
            )
        }

        /// An envelope whose deadline the send margin reaches refuses before
        /// any request: at exactly the margin, and inside it. Nothing is
        /// recorded and the authorization stays open.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn authorized_submission_refuses_inside_the_margin_before_any_request() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            use crate::checked::resolve::PROTECTED_SEND_MARGIN_SECONDS;
            for seconds in [PROTECTED_SEND_MARGIN_SECONDS, 1] {
                let (envelope, binding) = envelope_due_in(seconds);
                let case = Case::with_envelope(&format!("submit-margin-{seconds}"), envelope).await;
                mount(&case.server, &case.envelope, MAINNET_PASSPHRASE, 0).await;
                let recorder = case.recorder(None);
                let authorization = case.grant_for(case.endpoint(), binding);
                let id = authorization.id();

                assert_eq!(
                    refused(case.submit(&recorder, authorization).await),
                    CheckedPrecondition::DeadlineWithinMargin,
                    "{seconds}"
                );
                assert_eq!(requests(&case.server).await, 0, "{seconds}");
                assert_not_consumed(&case, &recorder, id);
                assert!(
                    case.fx
                        .receipts
                        .get(&case.envelope_hash())
                        .unwrap()
                        .is_none(),
                    "{seconds}: no receipt"
                );
                assert!(case.fx.audit_kinds().is_empty(), "{seconds}: no row");
                assert!(recorder.outcomes().is_empty(), "{seconds}");
            }
        }

        /// A consumption that outlasts the send-by instant, the deadline less
        /// the margin, sends nothing and reports one unsent outcome: the
        /// converted holds are released, the pending row is closed, the
        /// receipt is removed, and the authorization stays used.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn authorized_submission_sends_by_the_margin() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            use crate::checked::resolve::PROTECTED_SEND_MARGIN_SECONDS;
            // The send-by instant lies one second ahead of the fixture clock.
            let (envelope, binding) = envelope_due_in(PROTECTED_SEND_MARGIN_SECONDS + 1);
            let case = Case::with_envelope("submit-send-by", envelope).await;
            mount(&case.server, &case.envelope, MAINNET_PASSPHRASE, 0).await;
            let mut recorder = case.recorder(None);
            recorder.consume_delay = Duration::from_millis(1500);
            let authorization = case.grant_for(case.endpoint(), binding);
            let id = authorization.id();

            assert_eq!(
                refused(case.submit(&recorder, authorization).await),
                CheckedPrecondition::DeadlineWithinMargin
            );
            assert_eq!(recorder.consumes(), 1);
            assert_eq!(recorder.outcomes(), ["not_sent"]);
            assert_eq!(
                methods_asked(&case.server).await,
                ["getNetwork", "getLedgerEntries"],
                "nothing is sent"
            );
            assert!(!case.reservation_is_open(), "the holds are released");
            case.fx.assert_used_without_holds(id);
            assert!(
                case.fx
                    .receipts
                    .get(&case.envelope_hash())
                    .unwrap()
                    .is_none(),
                "the receipt is removed"
            );
            assert_eq!(
                case.fx.audit_kinds(),
                ["value_action_pending", "value_action_failed"]
            );
            case.server.verify().await;
        }

        #[tokio::test(start_paused = true)]
        #[serial(clock)]
        #[serial]
        async fn authorized_submission_resend_past_margin_keeps_records() {
            use std::sync::atomic::AtomicBool;
            use std::sync::mpsc;
            use stellar_agent_test_support::timing::{ClockHold, drive_call, wait_until};

            struct GatedDelayedResponder {
                inner: DelayedResponder,
                arrived: Arc<AtomicBool>,
                release: Mutex<Option<mpsc::Receiver<()>>>,
            }

            impl wiremock::Respond for GatedDelayedResponder {
                fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
                    self.arrived.store(true, Ordering::SeqCst);
                    if let Some(rx) = self.release.lock().unwrap().take() {
                        let _ = rx.recv();
                    }
                    wiremock::Respond::respond(&self.inner, request)
                }
            }

            let _hold = ClockHold::new();
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            use crate::checked::resolve::PROTECTED_SEND_MARGIN_SECONDS;
            let (envelope, binding) = envelope_due_in(PROTECTED_SEND_MARGIN_SECONDS + 1);
            let case = Case::with_envelope("submit-resend-send-by", envelope).await;
            for (rpc_method, result) in [
                ("getNetwork", get_network_result(MAINNET_PASSPHRASE)),
                ("getLedgerEntries", case.envelope.ledger_entries_result()),
            ] {
                Mock::given(method("POST"))
                    .and(body_partial_json(json!({ "method": rpc_method })))
                    .respond_with(SubmissionEchoResponder::new(result, MAINNET_PASSPHRASE))
                    .mount(&case.server)
                    .await;
            }
            let first_send = Arc::new(AtomicBool::new(false));
            let (release_tx, release_rx) = mpsc::channel();
            Mock::given(method("POST"))
                .and(body_partial_json(json!({ "method": "sendTransaction" })))
                .respond_with(GatedDelayedResponder {
                    inner: DelayedResponder {
                        inner: SubmissionEchoResponder::new(
                            json!({
                                "hash": case.envelope.tx_hash_hex(),
                                "status": "TRY_AGAIN_LATER",
                                "latestLedger": 1000,
                                "latestLedgerCloseTime": "1699999999"
                            }),
                            MAINNET_PASSPHRASE,
                        ),
                        delay: Duration::from_millis(1500),
                    },
                    arrived: Arc::clone(&first_send),
                    release: Mutex::new(Some(release_rx)),
                })
                .expect(1)
                .named("sendTransaction")
                .mount(&case.server)
                .await;
            let recorder = case.recorder(None);
            let authorization = case.grant_for(case.endpoint(), binding);
            let id = authorization.id();

            let result = drive_call(case.submit(&recorder, authorization), |probe| async move {
                wait_until("first sendTransaction", || {
                    first_send.load(Ordering::SeqCst) || probe.finished()
                })
                .await;
                if !probe.finished() {
                    tokio::time::advance(Duration::from_millis(1500)).await;
                }
                let _ = release_tx.send(());
            })
            .await;
            let Err(AuthorizedPathError::Wallet(error)) = &result else {
                panic!("{result:?}");
            };
            assert!(matches!(error.inner(), WalletError::Submission(
                SubmissionError::TxTimeout { tx_hash, .. }
            ) if tx_hash == case.envelope.tx_hash_hex()));
            let reply = stellar_agent_core::Envelope::err(error).error.unwrap();
            assert!(reply.message.contains("A signed object left"));
            assert!(reply.details.unwrap()["envelope_hash"].is_string());
            assert_eq!(recorder.consumes(), 1);
            assert_eq!(recorder.outcomes(), ["transport_after_send"]);
            assert!(case.reservation_is_open());
            case.fx.assert_used_without_holds(id);
            assert_eq!(case.receipt_status(), ReceiptStatus::Pending);
            assert_eq!(case.fx.audit_kinds(), ["value_action_pending"]);
            case.server.verify().await;
        }

        /// The intent the consumption records carries the attempt's send-by
        /// instant: the envelope's deadline less the send margin, in Unix
        /// milliseconds.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn the_intent_carries_the_attempt_send_by() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            use crate::checked::resolve::PROTECTED_SEND_MARGIN_SECONDS;
            let case = Case::new("submit-intent-send-by").await;
            mount(&case.server, &case.envelope, MAINNET_PASSPHRASE, 1).await;
            let recorder = case.recorder(None);

            case.submit(&recorder, case.grant())
                .await
                .expect("a valid grant submits");

            assert_eq!(
                recorder.send_bys(),
                [Some(
                    (NOW / 1000 + 120) * 1000 - PROTECTED_SEND_MARGIN_SECONDS * 1000
                )]
            );
            case.server.verify().await;
        }

        /// A refusal leaves the public entry point as the generic protected
        /// authorization refusal.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_refused_grant_reports_the_authorization_refusal() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let case = Case::new("submit-code").await;
            mount(&case.server, &case.envelope, MAINNET_PASSPHRASE, 0).await;
            let recorder = case.recorder(None);

            let error = submit_authorized_transaction_and_wait(
                &case.client,
                None,
                case.envelope.envelope_xdr(),
                TIMEOUT,
                MAINNET_PASSPHRASE,
                None,
                &recorder,
                CheckedConsumer::McpPay,
                MainnetSubmitGrant::Tx(case.grant()),
            )
            .await
            .expect_err("another consumer is refused");

            assert_eq!(error.code(), "network.protected_authorization_refused");
            assert_eq!(requests(&case.server).await, 0);
        }
    }
}
