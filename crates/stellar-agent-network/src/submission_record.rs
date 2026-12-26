//! Durable record of a submission, written before the transaction is sent.
//!
//! See [submission recording](https://github.com/Soneso/stellar-agent-wallet/blob/next/docs/maintainers/architecture.md#submission-recording)
//! for the shared coordinator, independent commits, best-effort cleanup and lock order.
//!
//! # Why the record comes first
//!
//! `sendTransaction` returning an error, or the confirmation poll running out
//! of time, says nothing about whether the signed bytes reached the network.
//! The submit layer cannot tell a refused connection from a lost response, and
//! a transaction that landed after the poll gave up still moved value. A
//! record written only on the confirmed path therefore leaves the wallet with
//! no memory of a submission that may have applied: the spend is uncounted,
//! the audit log is silent, and the next attempt at the same intent has
//! nothing to refuse against.
//!
//! So the record is written first. [`SubmissionRecorder::pre_send`] runs after
//! the endpoint identity probe and the signature-binding check, immediately
//! before the send, and refuses the send when it cannot write.
//! [`SubmissionRecorder::outcome`] runs at every exit after the send. On
//! standard testnet, a reported success is recorded on the receipt and in the
//! reservation, which keeps counting through its accounting horizon. On
//! mainnet and protected testnet, a reported primary success updates the local
//! accounting observation only: the receipt stays `Pending` without a final
//! ledger and the operation stays `SentOutcomeUnknown` until checked paired
//! recovery establishes the outcome. A reported failure, a refused send, a transport
//! failure and a poll timeout leave the receipt, the pending row and the
//! reservation standing. Every sent outcome consumes the
//! approval nonce, with canonical-operation consumption deferred for a live retry.
//! Unlinked window entries end through checked recovery, their accounting horizon,
//! or an acknowledged untimed clear. Classified bound signed-intent window legs keep
//! their ledger-witness horizon after clear; intents without an authenticated
//! purpose or execution bound count indefinitely. Total-budget debits need their
//! own release proof.
//!
//! # The audit tip anchor
//!
//! Where the wallet's recorder writes through a keyed audit writer, a
//! submission is sent only while the audit log's tip anchor covers its pending
//! row. The recorder checks the anchor before and after appending the row.
//! For an unexposed submission, the first check precedes the receipt and
//! reservation. A later refusal attempts reservation release, a
//! `value_action_failed` row and receipt removal, each best-effort and logged.
//! For an exposed intent, receipt claiming precedes the first anchor check.
//! A refusal retains recorded state and attempts approval consumption.
//! The second check holds the writer guard that appends the pending row,
//! covering that row and any outbox rows drained ahead of it.
//!
//! A failed row settles every pending row that carries the same envelope hash.
//! After an unexposed anchor refusal, the recorder attempts to close the row once its
//! checks pass. With window entries, the reservation's duplicate check under
//! the window lock must find no pending or confirmed record for the hash.
//! Without window entries, the receipt gate must record a new receipt, so no
//! other receipt carries the hash. A resend that the duplicate check refuses
//! keeps its row open, and the original submission's settlement closes both.
//! For an unexposed reservation error other than a duplicate refusal, the
//! recorder also attempts to close the row. The duplicate check may not run before that
//! error, so ownership can remain unproven.
//!
//! On the unauthorized path, after receipt loss a closing row can also settle
//! the original submission.
//! Without current window entries, a reservation from an earlier stateful
//! policy can remain and let reconciliation recover its identity. Without
//! that reservation, reconciliation has no record left to reconcile it by.
//! An outcome row the original process writes later wins the lookup.
//!
//! # A checked-chain grant
//!
//! [`SubmissionRecorder::pre_send_authorized`] is the branch a submission
//! under a checked-chain grant takes in place of `pre_send`. The wallet's recorder
//! first refuses, without any effect, a grant that does not belong to it: the
//! recorder names another authorization, operation attempt, window store,
//! profile or protections than the grant. A recorder built without an
//! authorization id passes when the other facts fit. It then
//! claims a receipt and checks window reservations. Under one writer guard it
//! checks retained audit ownership, appends a pending row, and reads fresh audit
//! facts. An owed settlement refuses before the row even
//! when the original policy had no holds. It then consumes the grant's
//! authorization in the ledger instead of recording a
//! reservation: the authorization's holds become this submission's pending
//! window records and the authorization is used. The audit facts the
//! consumption compares are read under the guard that appended the pending
//! row, and a tip the anchor does not cover refuses before the consumption. A
//! refusal of the consumption unwinds as a reservation refusal does, and a
//! submission-mark failure after it attempts release of the converted records.
//! Its local unsent proof also releases total-budget debits when present.
//! That proof releases grant-derived rows even when the recorder has no entries.
//! The authorization stays used.
//! The proof it returns is what the send depends on.
//!
//! # Identity
//!
//! Two identities address a submission:
//!
//! - The envelope hash, `SHA-256` over the bytes of the submitted base64
//!   envelope string ([`crate::submit::envelope_hash_hex`]), keys the receipt
//!   and the window reservation. It is the identity of that exact string.
//! - `(source account, sequence)` is the identity the network enforces: at
//!   most one transaction per pair can ever apply. A rebuilt envelope for the
//!   same intent picks a fresh fee from live fee stats and hashes differently,
//!   so the pair, not the hash, is what makes a duplicate submission
//!   recognizable.
//!
//! The transaction hash, `SHA-256(network_id ‖ tagged transaction)`, is
//! computed locally from the decoded envelope before the send and is what the
//! agent reconciles with afterwards.

use std::sync::{Arc, Mutex, MutexGuard};

use stellar_agent_core::audit_log::reader::{ValueActionSettlement, try_value_action_settlement};
use stellar_agent_core::audit_log::schema::ValueLegRecord;
use stellar_agent_core::audit_log::writer::{AuditWriter, VerifiedTipFacts};
use stellar_agent_core::audit_log::{AuditEntry, PolicyDecision, WriterError};
use stellar_agent_core::error::{NetworkError, SubmissionError, ValidationError, WalletError};
use stellar_agent_core::profile::receipt::{
    BeginSubmissionOutcome, PaymentDestinations, ReceiptStatus, ReceiptStore, ReceiptStoreError,
};
use stellar_agent_core::profile::schema::Profile;

use crate::checked::consumed::AuthorizationConsumed;
use crate::checked::refusal::AuthorizedPathError;
use crate::checked::{AuditFacts, AuthorizationDomain, CheckedPrecondition, RecomputedFacts};
use crate::policy_state::{
    CommittedBatch, ConsumptionBinding, ConsumptionExposure, ExposureIdentity, OperationId,
    OperationRecorder, OperationResult, OperationState, PersistedWindowStore, SubmissionBinding,
    SubmissionHold, TransitionEvidence, WindowStoreError,
};
use crate::sequence_floor::SequenceFloorHook;
use crate::submit::redact_tx_hash;
use stellar_agent_core::observability::redact::redact_strkey_first5_last5 as redact_account;

/// A pending-writer boundary observer for lock-discipline tests.
#[cfg(feature = "test-hooks")]
pub type PendingWriterHook = Arc<dyn Fn(&Profile, &PersistedWindowStore) + Send + Sync>;

#[cfg(feature = "test-hooks")]
static PENDING_WRITER_HOOK: Mutex<Option<PendingWriterHook>> = Mutex::new(None);

/// Restores the pending-writer observer when the fixture ends.
#[cfg(feature = "test-hooks")]
#[must_use]
pub struct PendingWriterHookGuard(Option<PendingWriterHook>);

#[cfg(feature = "test-hooks")]
impl Drop for PendingWriterHookGuard {
    fn drop(&mut self) {
        *PENDING_WRITER_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = self.0.take();
    }
}

/// Installs an observer immediately before pending-row writer acquisition.
#[cfg(feature = "test-hooks")]
pub fn observe_pending_writer_for_test(hook: PendingWriterHook) -> PendingWriterHookGuard {
    PendingWriterHookGuard(
        PENDING_WRITER_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(hook),
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// SubmissionIntent
// ─────────────────────────────────────────────────────────────────────────────

/// What the submit layer knows about a transaction it is about to send.
///
/// Every field is derived from the decoded envelope and the reads that precede
/// the send, so the submit layer can build it without knowing anything about
/// the verb that produced the envelope. What the verb knows, which tool, which
/// chain, which value legs, belongs to the recorder implementation the verb
/// constructs.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmissionIntent {
    /// The network for envelope hashing and validation.
    pub chain_scope: crate::policy_state::ChainScope,
    /// `SHA-256` over the bytes of the submitted base64 envelope string, 64
    /// lowercase hex characters. Keys the receipt and the window reservation.
    pub envelope_hash: String,

    /// `SHA-256(network_id ‖ tagged transaction)`, 64 lowercase hex
    /// characters, computed locally before the send.
    pub tx_hash: String,

    /// The account whose sequence the transaction consumes, a `G...` strkey.
    /// For a fee-bump this is the INNER transaction's source.
    pub source: String,

    /// The sequence number the transaction consumes. For a fee-bump this is
    /// the INNER transaction's sequence.
    pub sequence: i64,

    /// `TimeBounds.maxTime` in absolute unix seconds; `0` means no time bound,
    /// matching the XDR.
    pub max_time: u64,

    /// The endpoint's latest ledger immediately before the send, read from the
    /// `getLedgerEntries` response the signature-binding check already makes.
    pub submission_ledger: u32,
    /// Independent provenance bound to this submission.
    pub submission_anchor: Option<crate::policy_state::SubmissionAnchor>,

    /// The instant after which no `sendTransaction` attempt of this
    /// submission starts, in Unix milliseconds on the clock of
    /// [`crate::clock::now_ms`]; `None` when the attempt has no
    /// send-by instant.
    ///
    /// A mainnet submission derives it from the envelope's `maxTime` less the
    /// send margin. Another submission carries the send-by instant its caller
    /// passed, converted at the moment the intent is built.
    pub send_by_ms: Option<u64>,

    /// Complete payment provenance decoded from the submitted envelope.
    pub destinations: PaymentDestinations,
}

impl SubmissionIntent {
    /// Binds verified single-SAC provenance to this exact submission.
    /// The existing recorder and recovery retain it through reservations and receipts.
    /// No unverified contract-call shape supplies a C destination.
    ///
    /// # Errors
    /// Returns the closed invalid-payment refusal for a different network,
    /// source, sequence, or transaction hash, or an envelope hashing failure.
    fn with_sac_payment(
        mut self,
        payment: &stellar_agent_core::sac_payment::VerifiedSacPayment,
    ) -> Result<Self, WalletError> {
        let envelope = stellar_xdr::TransactionEnvelope::Tx(stellar_xdr::TransactionV1Envelope {
            tx: payment.transaction().clone(),
            signatures: Default::default(),
        });
        if self.chain_scope.chain() != payment.context().chain()
            || self.source != payment.summary().source
            || self.sequence != payment.transaction().seq_num.0
            || self.tx_hash
                != crate::submit::compute_local_tx_hash_hex(
                    &envelope,
                    payment.context().chain().network_passphrase(),
                )?
        {
            return Err(stellar_agent_core::sac_payment::SacPaymentError::Invalid.into());
        }
        self.destinations = PaymentDestinations::from_sac_payment(payment);
        Ok(self)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// SubmissionOutcome
// ─────────────────────────────────────────────────────────────────────────────

/// What became of a submission after the send.
///
/// Matched exhaustively at every consumer: the record disposition differs per
/// variant, so a new way for a submission to end has to make every recorder
/// fail to compile rather than fall into a catch-all that settles it by
/// accident. The enum carries no `#[non_exhaustive]` for that reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmissionOutcome {
    /// The endpoint reports inclusion.
    Success {
        /// The ledger the transaction confirmed in, when the endpoint reports
        /// one.
        ledger: Option<u32>,
        /// Close time of the applying ledger, in unix seconds.
        created_at: Option<i64>,
    },

    /// An endpoint reports failure. Possible spending remains reserved.
    OnChainFailed {
        /// Stable wire code for the failure, from the same XDR mapping the
        /// returned error uses.
        code: String,
    },

    /// The endpoint refuses exposed bytes. The observation authorizes no refund.
    Rejected {
        /// Stable wire code for the refusal.
        code: String,
        /// Non-secret diagnostic detail, carrying the result code the endpoint
        /// reported.
        error: String,
        /// Whether the refusal shows that the transaction's sequence number
        /// was still free. `false` when nothing is known about it.
        sequence_unused: bool,
    },

    /// The transaction was accepted for inclusion and was not confirmed within
    /// the submission timeout. It may still apply.
    Timeout {
        /// The locally computed transaction hash to reconcile against.
        tx_hash: String,
    },

    /// The send left the outcome unknown after the bytes may have been
    /// transmitted.
    ///
    /// Covers every post-send condition that settles nothing: a transport
    /// failure the layer cannot classify as transmitted or not, an endpoint
    /// that stops answering the confirmation poll, an endpoint whose
    /// reported transaction hash does not describe the transaction that was
    /// sent, and on a protected chain a negative answer no independent witness
    /// confirms: a send refusal, and a `FAILED` confirmation the oracle at the
    /// authorization's signed oracle host does not confirm with a `FAILED`
    /// answer for the same hash and a failure result. Mainnet and protected
    /// Testnet follow the same rule.
    TransportAfterSend {
        /// Non-secret diagnostic detail naming the condition.
        error: String,
    },

    /// No `sendTransaction` attempt started: the send-by instant passed after
    /// the pre-send record and before the first attempt.
    ///
    /// This says nothing about signatures usable outside this send. The submit
    /// wrapper converts this to `Rejected` for any `ExposedIntent`. The wallet
    /// recorder also retains a direct report when it marks the envelope exposed.
    /// Grant consumption commits operation exposure before the first send.
    /// The attempt ends as `SentOutcomeUnknown` even if local cleanup succeeds.
    NotSent {
        /// Stable wire code of the refusal the caller receives.
        code: String,
        /// Non-secret diagnostic detail naming the condition.
        error: String,
    },
}

// ─────────────────────────────────────────────────────────────────────────────
// SubmissionRecorder
// ─────────────────────────────────────────────────────────────────────────────

/// The seam through which the submit layer records a submission.
///
/// Object-safe. A smart-account signing flow admits its intent through
/// [`Self::admit_signed_intent`] before its first signature and binds its final
/// envelope through [`Self::pre_send_bound`]. Another call site with nothing
/// to record passes `None`.
#[async_trait::async_trait]
pub trait SubmissionRecorder: Send + Sync {
    /// Admits all authority before its first signature.
    ///
    /// # Errors
    /// Refuses when this recorder does not support intent admission.
    async fn admit_signed_intent(
        &self,
        _plan: &crate::SignedIntentPlan,
    ) -> Result<crate::IntentProof, WalletError> {
        Err(crate::signed_intent::unavailable("unsupported_recorder"))
    }

    /// Cancels an admission whose proof remains unconsumed.
    ///
    /// # Errors
    /// Refuses when this recorder does not support intent cancellation.
    async fn cancel_unexposed(&self, _proof: crate::IntentProof) -> Result<(), WalletError> {
        Err(crate::signed_intent::unavailable("unsupported_recorder"))
    }

    /// Binds the final envelope before recording its submission.
    ///
    /// # Errors
    /// Refuses when this recorder does not support intent binding.
    async fn pre_send_bound(
        &self,
        _intent: &SubmissionIntent,
        _binding: &crate::IntentBinding<'_>,
    ) -> Result<(), WalletError> {
        Err(crate::signed_intent::unavailable("unsupported_recorder"))
    }

    /// Records the submission as sent with an unknown outcome, immediately
    /// before `sendTransaction`.
    ///
    /// # Errors
    ///
    /// Returning an error refuses the send. Implementations return one when
    /// the record cannot be written or the audit log's tip anchor does not
    /// cover it, when a pending record already holds this transaction's
    /// `(source, sequence)`, and when the spending window already holds these
    /// signed bytes.
    async fn pre_send(&self, intent: &SubmissionIntent) -> Result<(), WalletError>;

    /// Records the submission and consumes the grant's checked-chain authorization,
    /// immediately before `sendTransaction`, in place of
    /// [`Self::pre_send`].
    ///
    /// The returned proof is what the send depends on, and only this crate
    /// can construct one: an implementation that consumes nothing keeps the
    /// default, which refuses.
    ///
    /// # Errors
    ///
    /// Returning an error refuses the send. The default returns
    /// `network.protected_authorization_refused`; the wallet's recorder also
    /// returns it, without any effect, for a grant that does not belong to it,
    /// as [the module documentation](crate::submission_record#a-checked-chain-grant)
    /// defines, and returns the refusals of [`Self::pre_send`] and of the consumption.
    async fn pre_send_authorized(
        &self,
        intent: &SubmissionIntent,
        grant: crate::RecorderSubmitGrant,
    ) -> Result<AuthorizationConsumed, WalletError> {
        let _ = (intent, grant);
        Err(WalletError::Network(
            NetworkError::ProtectedAuthorizationRefused,
        ))
    }

    /// Settles the record against what the network said.
    ///
    /// Reports send outcomes and refusals after recording. Send expiry before
    /// the first send reports [`SubmissionOutcome::NotSent`], converted to
    /// [`SubmissionOutcome::Rejected`] by the exposed-intent wrapper.
    /// An authorized consumption-proof mismatch also reports `Rejected`.
    /// It cannot fail the caller. Recording failures are logged.
    async fn outcome(&self, intent: &SubmissionIntent, outcome: &SubmissionOutcome);
}

// ─────────────────────────────────────────────────────────────────────────────
// Wallet implementation
// ─────────────────────────────────────────────────────────────────────────────

/// The audit writer a recorder writes its rows through.
pub type AuditWriterHandle = Arc<Mutex<AuditWriter>>;

/// The approval entry a commit spends, and where to find it.
#[derive(Debug, Clone)]
pub struct ApprovalTombstone {
    /// Directory holding the profile's pending-approval store.
    pub store_dir: std::path::PathBuf,
    /// Profile name, which names the store file inside that directory.
    pub profile_name: String,
    /// The approval nonce the commit presented.
    pub approval_nonce: String,
}

/// The operation attempt a submission advances: the record and the attempt
/// that `begin_attempt` opened before the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationAttempt {
    /// The operation the submission serves.
    pub operation_id: OperationId,
    /// The attempt the submission sends, starting at 1.
    pub attempt_index: u32,
}

/// How an operation attempt ends at the submitter.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AttemptEnd {
    /// No send of the attempt's payload started; `code` names the refusal.
    NotSent {
        /// The wire code of the refusal that stopped the attempt.
        code: String,
    },
    /// The payload was exposed and may have reached the network.
    SentOutcomeUnknown {
        /// The refusal that stopped the attempt, if known.
        code: Option<String>,
        /// The network transaction hash, when the payload is a transaction.
        tx_hash: Option<[u8; 32]>,
    },
}

/// Records the end of `attempt` in the operation store of `profile`.
///
/// An unclaimed `NotSent` end before any signing claim proves that no send
/// started, so the attempt's authorization gets its `Always` release row of
/// class `proved_unspent` in the same commit. Once claimed, `NotSent` neither
/// classifies the authorization unused nor releases its pair. A
/// `SentOutcomeUnknown` end needs the attempt's committed exposure. A repeated
/// end in the same state writes nothing.
///
/// The writer lock is taken before the window lock.
///
/// # Errors
///
/// The operation store's refusals, rendered as
/// [`crate::operation_entry::operation_refusal`] renders them, and
/// `submission.record_unavailable` for a poisoned writer.
fn end_operation_attempt(
    window: &PersistedWindowStore,
    profile: &Profile,
    writer: &AuditWriterHandle,
    request_id: &str,
    attempt: OperationAttempt,
    end: AttemptEnd,
) -> Result<(), WalletError> {
    end_operation_attempt_committed(
        window,
        profile,
        writer,
        request_id,
        attempt,
        end,
        &mut CommittedBatch::default(),
    )
}

/// [`end_operation_attempt`], appending the transitions it commits to
/// `committed`, the sweep's adoptions and expiries included. An error adds
/// no entries; it does not establish rollback.
///
/// # Errors
///
/// The errors of [`end_operation_attempt`].
fn end_operation_attempt_committed(
    window: &PersistedWindowStore,
    profile: &Profile,
    writer: &AuditWriterHandle,
    request_id: &str,
    attempt: OperationAttempt,
    end: AttemptEnd,
    committed: &mut CommittedBatch,
) -> Result<(), WalletError> {
    let (to, tx_hash, error_code) = match end {
        AttemptEnd::NotSent { code } => (OperationState::NotSent, None, Some(code)),
        AttemptEnd::SentOutcomeUnknown { tx_hash, code } => {
            (OperationState::SentOutcomeUnknown, tx_hash, code)
        }
    };
    let evidence = TransitionEvidence {
        result: Some(OperationResult {
            tx_hash,
            error_code,
            ..OperationResult::default()
        }),
        ..TransitionEvidence::default()
    };
    let mut guard = lock_audit(writer)?;
    let mut recorder = OperationRecorder::new(window, profile, &mut *guard, request_id);
    let ended = recorder.transition(
        attempt.operation_id,
        Some(attempt.attempt_index),
        to,
        &evidence,
    );
    committed.append(recorder.take_committed());
    ended
        .map(|_| ())
        .map_err(crate::operation_entry::operation_refusal)
}

/// Everything the wallet's recorder needs that the submit layer does not know.
///
/// Built by the verb that is about to submit. The optional halves are the
/// parts only one binary has: the sequence floor is process-local state the
/// MCP server owns, and the approval entry exists only on a commit path that
/// presented one.
pub struct WalletSubmissionRecorder<'a> {
    sac_payment: Option<stellar_agent_core::sac_payment::VerifiedSacPayment>,
    signing_sizing: Option<stellar_agent_core::policy::v1::CheckedSizing>,
    witness: Option<stellar_agent_core::audit_log::CrossCheckRecord>,
    /// The authorization this recorder was built from; `None` for a recorder
    /// built without one, which carries no operation attempt.
    pub(crate) authorization: Option<crate::checked::AuthorizationId>,
    pub(crate) profile: &'a Profile,
    pub(crate) profile_name: String,
    tool: &'static str,
    chain_id: Option<String>,
    policy_decision: PolicyDecision,
    legs: Vec<ValueLegRecord>,
    window_entries: Vec<stellar_agent_core::policy::v1::criteria::state_store::WindowEntry>,
    receipts: ReceiptStore,
    pub(crate) window: PersistedWindowStore,
    audit: Option<AuditWriterHandle>,
    nonce_id: Option<String>,
    request_id: String,
    now_ms: u64,
    sequence_floor: Option<&'a dyn SequenceFloorHook>,
    approval: Option<ApprovalTombstone>,
    /// The envelope hash whose approval consumption a restricted submission
    /// owes, recorded by its outcome; `None` when consumption is not deferred.
    owed_approval: Option<std::sync::Mutex<Option<String>>>,
    provenance: Option<stellar_agent_core::protected::decision::ProtectedProvenance>,
    pub(crate) operation: Option<OperationAttempt>,
    pre_exposure_ledger: Option<u32>,
    observation: Option<crate::policy_state::WindowObservation>,
    exposed: std::sync::Mutex<std::collections::HashMap<String, String>>,
    failed_exposed_approval: std::sync::Mutex<Option<String>>,
}

impl std::fmt::Debug for WalletSubmissionRecorder<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletSubmissionRecorder")
            .field("profile_name", &self.profile_name)
            .field("tool", &self.tool)
            .field("chain_id", &self.chain_id)
            .field("window_entry_count", &self.window_entries.len())
            .field("has_audit_writer", &self.audit.is_some())
            .field("has_sequence_floor", &self.sequence_floor.is_some())
            .field("has_approval", &self.approval.is_some())
            .field("has_provenance", &self.provenance.is_some())
            .field("operation", &self.operation)
            .finish()
    }
}

impl<'a> WalletSubmissionRecorder<'a> {
    /// Attaches the policy engine's checked sizing for signing admission.
    #[must_use]
    pub fn with_signing_sizing(
        mut self,
        sizing: stellar_agent_core::policy::v1::CheckedSizing,
    ) -> Self {
        self.signing_sizing = Some(sizing);
        self
    }

    /// Carries a completed oracle comparison into the pending audit row.
    #[must_use]
    pub fn with_witness(mut self, witness: Option<&crate::cross_check::CrossCheckWitness>) -> Self {
        self.witness = witness.map(crate::cross_check::CrossCheckWitness::record);
        self
    }

    /// Carries the mainnet policy provenance into the pending audit row: the
    /// policy digest and the deciding rule's index.
    #[must_use]
    pub fn with_provenance(
        mut self,
        provenance: stellar_agent_core::protected::decision::ProtectedProvenance,
    ) -> Self {
        self.provenance = Some(provenance);
        self
    }

    /// Builds a recorder for one submission.
    ///
    /// `window_entries` are the window entries the policy engine sized for this
    /// action: the SAME derivation the gate evaluated and the audit rows carry.
    /// Each carries the limit its governing criterion compared the call
    /// against. `legs` is that same sizing in its audit-row form.
    ///
    /// `audit` is `None` only where the profile has no audit log to write to,
    /// which is the synthesized zero-configuration origin; every persisted
    /// profile supplies a writer and the pending row fails closed against it.
    #[must_use]
    #[allow(
        clippy::too_many_arguments,
        reason = "one construction site per verb; every field is call-site context the submit layer cannot derive"
    )]
    pub fn new(
        profile: &'a Profile,
        profile_name: impl Into<String>,
        tool: &'static str,
        chain_id: Option<String>,
        policy_decision: PolicyDecision,
        legs: Vec<ValueLegRecord>,
        window_entries: Vec<stellar_agent_core::policy::v1::criteria::state_store::WindowEntry>,
        receipts: ReceiptStore,
        window: PersistedWindowStore,
        audit: Option<AuditWriterHandle>,
        nonce_id: Option<String>,
        request_id: impl Into<String>,
        now_ms: u64,
    ) -> Self {
        Self {
            sac_payment: None,
            signing_sizing: None,
            authorization: None,
            profile,
            profile_name: profile_name.into(),
            tool,
            chain_id,
            policy_decision,
            legs,
            window_entries,
            receipts,
            window,
            audit,
            nonce_id,
            request_id: request_id.into(),
            now_ms,
            sequence_floor: None,
            approval: None,
            owed_approval: None,
            witness: None,
            provenance: None,
            operation: None,
            pre_exposure_ledger: None,
            observation: None,
            exposed: std::sync::Mutex::default(),
            failed_exposed_approval: std::sync::Mutex::default(),
        }
    }

    /// Supplies verified C provenance for submission callbacks.
    /// Each callback receiving a transaction binds these facts before projection,
    /// including the authorized pre-send callback.
    /// A pre-send mismatch ends an attached attempt as `NotSent` with the refusal code.
    #[must_use]
    pub fn with_sac_payment(
        mut self,
        payment: stellar_agent_core::sac_payment::VerifiedSacPayment,
    ) -> Self {
        self.sac_payment = Some(payment);
        self
    }

    fn sac_intent<'i>(
        &self,
        intent: &'i SubmissionIntent,
    ) -> Result<std::borrow::Cow<'i, SubmissionIntent>, WalletError> {
        match &self.sac_payment {
            Some(payment) => intent
                .clone()
                .with_sac_payment(payment)
                .map(std::borrow::Cow::Owned),
            None => Ok(std::borrow::Cow::Borrowed(intent)),
        }
    }

    /// Builds a recorder whose settlement entries are the authorization's minted holds.
    /// It keeps the authorization's id, which the authorized submission compares, and
    /// sends the operation attempt the authorization is linked to, if any.
    #[allow(
        clippy::too_many_arguments,
        reason = "the recorder binds the complete submission context"
    )]
    pub fn new_authorized<C: crate::CheckedChain>(
        profile: &'a Profile,
        profile_name: impl Into<String>,
        tool: &'static str,
        chain_id: Option<String>,
        policy_decision: PolicyDecision,
        legs: Vec<ValueLegRecord>,
        authorization: &crate::checked::authorization::Authorization<
            C,
            crate::checked::authorization::Transaction,
        >,
        receipts: ReceiptStore,
        window: PersistedWindowStore,
        audit: Option<AuditWriterHandle>,
        nonce_id: Option<String>,
        request_id: impl Into<String>,
        now_ms: u64,
    ) -> Self {
        Self {
            authorization: Some(authorization.id()),
            operation: authorization.header.operation.map(|link| OperationAttempt {
                operation_id: link.operation_id,
                attempt_index: link.attempt_index,
            }),
            ..Self::new(
                profile,
                profile_name,
                tool,
                chain_id,
                policy_decision,
                legs,
                authorization.entries().to_vec(),
                receipts,
                window,
                audit,
                nonce_id,
                request_id,
                now_ms,
            )
        }
    }

    /// Attaches the process-local confirmed-sequence floor, which only the
    /// long-lived MCP server holds.
    #[must_use]
    pub fn with_sequence_floor(mut self, hook: Option<&'a dyn SequenceFloorHook>) -> Self {
        self.sequence_floor = hook;
        self
    }

    /// Attaches the approval entry this commit spends, which only a commit
    /// path that presented one has.
    #[must_use]
    pub fn with_approval(mut self, approval: Option<ApprovalTombstone>) -> Self {
        self.approval = approval;
        self
    }

    /// Defers the approval consumption of a restricted submission: its
    /// outcome leaves the consumption owed in the receipt, and
    /// [`Self::complete_owed_approval`] completes it after the grant lease
    /// drops.
    #[must_use]
    pub fn with_deferred_approval(mut self, deferred: bool) -> Self {
        self.owed_approval = deferred.then(std::sync::Mutex::default);
        self
    }

    /// Completes the approval consumption a deferred outcome left owed.
    ///
    /// A failure keeps the receipt obligation and any in-process exposure
    /// retry. Status repair requires a submitted mark or durable exposure.
    pub fn complete_owed_approval(&self) {
        let mut owed = Vec::new();
        if let Some(slot) = &self.owed_approval
            && let Ok(mut guard) = slot.lock()
            && let Some(envelope_hash) = guard.take()
        {
            owed.push(envelope_hash);
        }
        if let Ok(mut guard) = self.failed_exposed_approval.lock()
            && let Some(envelope_hash) = guard.take()
            && !owed.contains(&envelope_hash)
        {
            owed.push(envelope_hash);
        }
        for envelope_hash in owed {
            if self.is_exposed(&envelope_hash) {
                let _ = self
                    .mark_submitted(&envelope_hash, ReceiptStore::mark_submitted_after_exposure);
            }
            self.repair_owed_approval(&envelope_hash);
        }
    }

    /// Attaches the operation attempt this submission sends.
    ///
    /// The consumption of the grant then commits the attempt's exposure in its
    /// own commit. Refusals before exposure end as `NotSent`. Later
    /// refusals end as `SentOutcomeUnknown`, even before the first send.
    #[cfg(test)]
    pub(crate) fn with_operation(mut self, operation: Option<OperationAttempt>) -> Self {
        self.operation = operation;
        self
    }

    /// Attaches the independent lower bound committed with exposure.
    #[must_use]
    pub fn with_pre_exposure_ledger(mut self, ledger: Option<u32>) -> Self {
        self.pre_exposure_ledger = ledger;
        self
    }

    /// Attaches the primary observation persisted under the audit writer guard.
    #[must_use]
    pub fn with_observation(
        mut self,
        observation: Option<crate::policy_state::WindowObservation>,
    ) -> Self {
        self.observation = observation;
        self
    }

    /// Ends the operation attempt as `NotSent` for a refusal before sending,
    /// including a contract-fact mismatch in a pre-send callback. Without an operation
    /// attempt or an audit writer it does nothing.
    pub(crate) fn end_unsent_attempt(&self, code: &str) {
        self.end_attempt(AttemptEnd::NotSent {
            code: code.to_owned(),
        });
    }

    /// Records `end` for the recorder's operation attempt. The submission's
    /// own result stands either way, so a failure is logged; the attempt
    /// then stays `Sending` until recovery reads it.
    fn end_attempt(&self, end: AttemptEnd) {
        let (Some(attempt), Some(writer)) = (self.operation, self.audit.as_ref()) else {
            return;
        };
        if let Err(error) = end_operation_attempt(
            &self.window,
            self.profile,
            writer,
            &self.request_id,
            attempt,
            end,
        ) {
            tracing::warn!(
                profile = %self.profile_name,
                tool = %self.tool,
                code = error.code(),
                "submission record: the operation attempt's end was not recorded; it stays \
                 sending until recovery reads it"
            );
        }
    }

    fn reservation(&self, intent: &SubmissionIntent) -> SubmissionHold {
        SubmissionHold {
            chain_scope: intent.chain_scope,
            destinations: intent.destinations.clone(),
            id: intent.envelope_hash.clone(),
            tx_hash: intent.tx_hash.clone(),
            source: intent.source.clone(),
            sequence: intent.sequence,
            max_time: intent.max_time,
            pending_since_ms: self.now_ms,
            submission_ledger: intent.submission_ledger,
            submission_anchor: intent.submission_anchor.clone(),
            operator_required: false,
        }
    }

    /// Checks that the audit log's tip anchor is current, refusing if the
    /// anchor is behind and cannot be repaired.
    ///
    /// Call order relative to the receipt claim is owned by `pre_send_inner`.
    /// Takes the writer guard only for the check and drops it on return. No
    /// writer, no check: the pending row is skipped there too.
    ///
    /// # Errors
    ///
    /// The refusal [`Self::audit_refusal`] maps the writer's error to.
    fn require_anchor_before_row(&self) -> Result<(), WalletError> {
        let Some(writer) = self.audit.as_ref() else {
            return Ok(());
        };
        lock_audit(writer)?
            .require_anchor_current()
            .map_err(|error| self.audit_refusal(error, BEFORE_ROW_CONTEXT))
    }

    /// Writes the pending audit row and checks that the tip anchor covers it.
    ///
    /// Fails closed where a writer exists: an unrecorded submission is one the
    /// value audit cannot account for. Where the profile has no audit log at
    /// all there is nothing to fail against, and the submission proceeds.
    ///
    /// The anchor check runs under the guard that appended the row, so no
    /// other append through this writer lands between the two. The guard is
    /// dropped on return, before any closing row is written. A row the anchor
    /// does not cover is durable, so it comes back as
    /// [`AnchorAfterRow::Behind`] rather than as an error: `pre_send` closes
    /// it only after the reservation step has decided whether this submission
    /// owns its envelope hash.
    ///
    /// # Errors
    ///
    /// The refusal for a row that could not be appended; no row exists then.
    fn write_pending_row(&self, intent: &SubmissionIntent) -> Result<AnchorAfterRow, WalletError> {
        let Some(writer) = self.audit.as_ref() else {
            return Ok(AnchorAfterRow::Current);
        };
        self.observe_pending_writer();
        let mut guard = lock_audit(writer)?;
        self.append_pending_row(&mut guard, intent)
            .map_err(|error| self.audit_refusal(error, APPEND_CONTEXT))?;
        Ok(match guard.require_anchor_current() {
            Ok(()) => AnchorAfterRow::Current,
            Err(error) => AnchorAfterRow::Behind(self.audit_refusal(error, AFTER_ROW_CONTEXT)),
        })
    }

    /// The pending value-action row of a submission, with the recorder's
    /// policy provenance when it carries one.
    fn pending_entry(&self, intent: &SubmissionIntent) -> AuditEntry {
        let entry = AuditEntry::new_value_action_pending(
            self.tool,
            self.chain_id.clone(),
            self.legs.clone(),
            redact_tx_hash(&intent.tx_hash),
            redact_account(&intent.source),
            intent.sequence,
            self.policy_decision.clone(),
            Some(intent.envelope_hash.clone()),
            self.nonce_id.clone(),
            self.approval
                .as_ref()
                .map(|approval| approval.approval_nonce.clone()),
            &self.request_id,
            self.witness.clone(),
        );
        match &self.provenance {
            Some(provenance) => entry.with_provenance(provenance),
            None => entry,
        }
    }

    /// Maps an audit-writer failure on the pending-row path to the refusal the
    /// caller reports.
    ///
    /// A tip-anchor mismatch and a missing anchor the log shows was written
    /// keep their own codes, because only `audit reanchor` addresses them.
    /// Every other failure is `submission.record_unavailable`:
    /// `context` names the step, and the writer error's text follows it with
    /// its `audit.*` sub-code where it has one, `audit.tip_anchor_unavailable`
    /// for an anchor that cannot be written.
    fn audit_refusal(&self, error: WriterError, context: &str) -> WalletError {
        match error {
            WriterError::TipAnchorMismatch { reason, .. } => {
                WalletError::Validation(ValidationError::AuditTipAnchorMismatch {
                    profile: self.profile_name.clone(),
                    reason: reason.to_owned(),
                })
            }
            WriterError::TipAnchorMissing { evidence, .. } => {
                WalletError::Validation(ValidationError::AuditTipAnchorMissing {
                    profile: self.profile_name.clone(),
                    evidence: evidence.describe().to_owned(),
                })
            }
            other => record_unavailable(format!("{context}: {other}")),
        }
    }

    /// Writes a settling audit row. The transaction is already beyond recall,
    /// so a failure is logged and does not disturb the caller.
    fn write_outcome_row(&self, entry: AuditEntry) {
        let Some(writer) = self.audit.as_ref() else {
            return;
        };
        match writer.lock() {
            Ok(mut guard) => {
                if let Err(e) = guard.write_entry(entry) {
                    tracing::warn!(
                        profile = %self.profile_name,
                        tool = %self.tool,
                        error = %e,
                        "submission record: outcome row NOT emitted"
                    );
                }
            }
            Err(_) => {
                tracing::warn!(
                    profile = %self.profile_name,
                    tool = %self.tool,
                    "submission record: audit writer mutex poisoned; outcome row NOT emitted"
                );
            }
        }
    }

    /// Advances the process-local sequence floor for this source account.
    ///
    /// Recorded on every outcome where the sequence may have been consumed, not
    /// only on a confirmed one: a build that assumes otherwise picks a number
    /// the network will reject. A refusal that shows the number as free
    /// ([`SubmissionOutcome::Rejected`] with `sequence_unused`) records none.
    async fn record_floor(&self, intent: &SubmissionIntent) {
        if let Some(hook) = self.sequence_floor {
            hook.record_confirmed(&intent.source, intent.sequence).await;
        }
    }

    /// Completes the receipt's durable approval-consumption obligation.
    ///
    /// A restricted submission holds the grant lease here, so it records the
    /// obligation as owed and leaves the approval store unopened.
    fn tombstone_approval(&self, intent: &SubmissionIntent) {
        if let Some(owed) = &self.owed_approval {
            if let Ok(mut owed) = owed.lock() {
                *owed = Some(intent.envelope_hash.clone());
            }
            return;
        }
        self.repair_owed_approval(&intent.envelope_hash);
    }

    /// Repairs the receipt's owed approval consumption, logging a refusal.
    fn repair_owed_approval(&self, envelope_hash: &str) {
        let Some(approval) = self.approval.as_ref() else {
            return;
        };
        let exposed_tx = self.exposed_tx_hash(envelope_hash);
        let exposed = exposed_tx
            .as_deref()
            .map(|tx_hash| (approval.approval_nonce.as_str(), tx_hash));
        if let Err(error) = repair_approval_consumption_inner(
            &self.receipts,
            envelope_hash,
            &approval.store_dir,
            &approval.profile_name,
            Some((&self.window, self.profile)),
            exposed,
        ) {
            if exposed_tx.is_some()
                && let Ok(mut failed) = self.failed_exposed_approval.lock()
            {
                *failed = Some(envelope_hash.to_owned());
            }
            tracing::warn!(
                profile = %self.profile_name,
                tool = %self.tool,
                error = %error,
                "submission record: approval consumption remains owed; status retries it"
            );
        }
    }
}

/// Completes an eligible receipt's approval tombstone and acknowledgement.
///
/// A submitted mark or durable exposure permits repair. A bound signed intent
/// or matching attempt outcome other than `NotSent` supplies durable exposure.
/// A reservation alone supplies none. Matching attempts all ending `NotSent`,
/// without a bound intent, prevent consumption and acknowledgement even for
/// a submitted receipt. Ambiguous matching attempts preserve the submitted
/// mark's eligibility. The same exclusion applies to sibling receipts.
///
/// The receipt holds the nonce durably, and every sent outcome consumes it,
/// a refused send included. A receipt of a canonical operation's attempt
/// keeps the nonce for a successor attempt while `window` names that
/// operation neither terminal nor past its execution expiry; its tombstone
/// stays owed and a later call completes it. Every receipt of one nonce
/// belongs to one operation, so the first tombstone's transaction names one
/// of them. A failed approval write or acknowledgement leaves a retryable
/// consumption repair for the next status call, and the commit gate
/// continues to refuse reuse.
///
/// # Errors
///
/// Returns `submission.record_unavailable` if a store cannot be read or
/// written, or the approval names a transaction no receipt of its nonce
/// holds.
pub fn repair_approval_consumption(
    receipts: &ReceiptStore,
    envelope_hash: &str,
    approval_dir: &std::path::Path,
    profile_name: &str,
    window: Option<(&PersistedWindowStore, &Profile)>,
) -> Result<(), WalletError> {
    repair_approval_consumption_inner(
        receipts,
        envelope_hash,
        approval_dir,
        profile_name,
        window,
        None,
    )
}

/// Repairs consumption from receipt and window evidence, with an optional exposed-envelope fallback.
fn repair_approval_consumption_inner(
    receipts: &ReceiptStore,
    envelope_hash: &str,
    approval_dir: &std::path::Path,
    profile_name: &str,
    window: Option<(&PersistedWindowStore, &Profile)>,
    exposed: Option<(&str, &str)>,
) -> Result<(), WalletError> {
    use stellar_agent_core::approval::{ApprovalKind, ConsumedOutcome};
    let receipt = match receipts.get(envelope_hash) {
        Ok(receipt) => receipt,
        Err(_) if exposed.is_some() => None,
        Err(e) => return Err(receipt_store_refusal(&e)),
    };
    let Some(receipt) = receipt else {
        let Some((nonce, tx_hash)) = exposed else {
            return Ok(());
        };
        let mut store = stellar_agent_core::approval::retry::open_with_retry(
            &approval_dir.join(format!("{profile_name}.toml")),
            stellar_agent_core::approval::retry::DEFAULT_RETRY_ATTEMPTS,
            stellar_agent_core::approval::retry::DEFAULT_RETRY_BACKOFF,
        )
        .map_err(|e| record_unavailable(format!("approval consumption store unavailable: {e}")))?;
        if let Some(entry) = store.get(nonce)
            && let ApprovalKind::Consumed {
                tx_hash: existing, ..
            } = &entry.kind
        {
            if existing != tx_hash {
                return Err(record_unavailable(
                    "approval consumption names a different transaction",
                ));
            }
        } else {
            store
                .record_sent_consumption(nonce, tx_hash, ConsumedOutcome::Unknown)
                .map_err(|e| {
                    record_unavailable(format!("approval consumption could not be written: {e}"))
                })?;
        }
        return Ok(());
    };
    let Some(nonce) = receipt.approval_nonce.as_deref() else {
        return Ok(());
    };
    let window_exposure = if exposed.is_some() {
        crate::policy_state::EnvelopeExposure::Unknown
    } else if let Some((window, profile)) = window {
        window
            .envelope_exposure(profile, envelope_hash)
            .map_err(|e| record_unavailable(format!("exposure check unreadable: {e}")))?
    } else {
        crate::policy_state::EnvelopeExposure::Unknown
    };
    if window_exposure == crate::policy_state::EnvelopeExposure::NotSent {
        return Ok(());
    }
    let window_exposed = window_exposure == crate::policy_state::EnvelopeExposure::Exposed;
    let allow_unmarked = exposed.is_some() || window_exposed;
    if !receipt.submitted && !allow_unmarked {
        return Ok(());
    }
    if !receipt.submitted && window_exposed {
        let _ = receipts.mark_submitted_after_exposure(envelope_hash);
    }
    let holders: Vec<_> = receipts
        .all()
        .map_err(|e| receipt_store_refusal(&e))?
        .into_iter()
        .filter(|holder| holder.approval_nonce.as_deref() == Some(nonce))
        .collect();
    let mut due_hashes = Vec::new();
    for holder in &holders {
        if holder.approval_consumed
            || !(holder.submitted || (allow_unmarked && holder.envelope_hash == envelope_hash))
        {
            continue;
        }
        if holder.envelope_hash != envelope_hash
            && let Some((window, profile)) = window
            && window
                .envelope_exposure(profile, &holder.envelope_hash)
                .map_err(|e| record_unavailable(format!("exposure check unreadable: {e}")))?
                == crate::policy_state::EnvelopeExposure::NotSent
        {
            continue;
        }
        due_hashes.push(holder.envelope_hash.as_str());
    }
    if due_hashes.is_empty() {
        return Ok(());
    }
    if let Some((window, profile)) = window
        && let Ok(signed) = stellar_agent_core::hex::decode_hex32(envelope_hash)
        && crate::policy_state::OperationStatus::new(window, profile)
            .approval_kept_for_retry(&signed)
            .map_err(|e| record_unavailable(format!("approval hold unreadable: {e}")))?
    {
        return Ok(());
    }
    let mut store = stellar_agent_core::approval::retry::open_with_retry(
        &approval_dir.join(format!("{profile_name}.toml")),
        stellar_agent_core::approval::retry::DEFAULT_RETRY_ATTEMPTS,
        stellar_agent_core::approval::retry::DEFAULT_RETRY_BACKOFF,
    )
    .map_err(|e| record_unavailable(format!("approval consumption store unavailable: {e}")))?;
    if let Some(entry) = store.get(nonce)
        && let ApprovalKind::Consumed { tx_hash, .. } = &entry.kind
    {
        if !holders.iter().any(|holder| &holder.tx_hash == tx_hash) {
            return Err(record_unavailable(
                "approval consumption names a different transaction",
            ));
        }
    } else {
        let outcome = if receipt.status.is_definitive_outcome() {
            ConsumedOutcome::Confirmed
        } else {
            ConsumedOutcome::Unknown
        };
        store
            .record_sent_consumption(nonce, &receipt.tx_hash, outcome)
            .map_err(|e| {
                record_unavailable(format!("approval consumption could not be written: {e}"))
            })?;
    }
    for hash in due_hashes {
        receipts
            .mark_approval_consumed(hash)
            .map_err(|e| receipt_store_refusal(&e))?;
    }
    Ok(())
}

#[async_trait::async_trait]
impl SubmissionRecorder for WalletSubmissionRecorder<'_> {
    async fn admit_signed_intent(
        &self,
        plan: &crate::SignedIntentPlan,
    ) -> Result<crate::IntentProof, WalletError> {
        let sizing = self
            .signing_sizing
            .as_ref()
            .filter(|sizing| sizing.entries() == self.window_entries)
            .ok_or_else(|| crate::signed_intent::unavailable("sizing_unverified"))?;
        crate::signed_intent::admit_checked(self.profile, &self.window, sizing, plan)
    }

    async fn cancel_unexposed(&self, proof: crate::IntentProof) -> Result<(), WalletError> {
        if proof.intent_id.is_none() {
            return Ok(());
        }
        self.window
            .cancel_signed_intent(self.profile, proof)
            .map_err(crate::signed_intent::store_refusal)
    }

    async fn pre_send_bound(
        &self,
        intent: &SubmissionIntent,
        binding: &crate::IntentBinding<'_>,
    ) -> Result<(), WalletError> {
        let projected = self
            .sac_intent(intent)
            .inspect_err(|error| self.end_unsent_attempt(error.code()))?;
        let intent = projected.as_ref();
        self.require_submission_scope(intent)
            .map_err(crate::signed_intent::store_refusal)?;
        let facts = crate::BindFacts::from_envelope(
            binding.envelope,
            intent.chain_scope.chain().network_passphrase(),
        )
        .map_err(crate::signed_intent::mismatch)?;
        if facts.envelope_hash != intent.envelope_hash || facts.tx_hash != intent.tx_hash {
            return Err(crate::signed_intent::mismatch("envelope"));
        }
        let linked = if let Some(id) = binding.exposure.intent_id() {
            self.window
                .bind_signed_intent(self.profile, id, &facts, &self.window_entries)
                .map_err(crate::signed_intent::store_refusal)?;
            Some(id)
        } else {
            binding.exposure.compare_bound(&facts)?;
            None
        };
        self.mark_exposed(&intent.envelope_hash, &intent.tx_hash);
        self.pre_send_inner(
            intent,
            AccountingAction::Reserve {
                linked,
                exposed: true,
            },
        )
        .map_err(|error| error.report("pre_send_bound"))
    }

    async fn pre_send(&self, intent: &SubmissionIntent) -> Result<(), WalletError> {
        let projected = self
            .sac_intent(intent)
            .inspect_err(|error| self.end_unsent_attempt(error.code()))?;
        self.pre_send_inner(
            projected.as_ref(),
            AccountingAction::Reserve {
                linked: None,
                exposed: false,
            },
        )
        .map_err(|error| error.report("pre_send"))
    }

    async fn pre_send_authorized(
        &self,
        intent: &SubmissionIntent,
        grant: crate::RecorderSubmitGrant,
    ) -> Result<AuthorizationConsumed, WalletError> {
        match grant {
            crate::RecorderSubmitGrant::Mainnet(grant) => {
                self.consume_for_submission(intent, grant)
            }
            crate::RecorderSubmitGrant::Testnet(grant) => {
                self.consume_for_submission(intent, grant)
            }
        }
        .map_err(|error| error.report("pre_send_authorized"))
    }

    async fn outcome(&self, intent: &SubmissionIntent, outcome: &SubmissionOutcome) {
        let Ok(projected) = self.sac_intent(intent) else {
            tracing::warn!(
                "submission record: mismatched contract facts; receipt and reservation retained"
            );
            return;
        };
        let intent = projected.as_ref();
        if let Err(error) = self.require_submission_scope(intent) {
            tracing::warn!(profile = %self.profile_name, tool = %self.tool, ?error,
                "submission record: outcome not recorded; the receipt and reservation stand until reconciliation");
            return;
        }
        match outcome {
            SubmissionOutcome::Success { ledger, created_at } => {
                self.end_sent_attempt(intent, None);
                // A primary observation retains a protected receipt and any
                // checked evidence already projected by recovery.
                if !self.profile.protection_requirements().is_protected() {
                    self.finalize_receipt(intent, ReceiptStatus::Success, *ledger);
                }
                self.settle_window(intent, WindowSettlement::Confirm(*created_at), None);
                self.record_floor(intent).await;
                self.tombstone_approval(intent);
            }
            SubmissionOutcome::OnChainFailed { .. }
            | SubmissionOutcome::Rejected { .. }
            | SubmissionOutcome::Timeout { .. }
            | SubmissionOutcome::TransportAfterSend { .. } => {
                // The transaction may still apply. Existing receipts, pending
                // audit rows and reservations stand. Unlinked window entries
                // end at their horizon, checked recovery, or an untimed clear.
                // Classified bound signed-intent window legs keep their
                // ledger-witness horizon; an intent without an authenticated
                // purpose or execution bound counts indefinitely.
                // Total debits require their own checked release proof.
                self.end_sent_attempt(intent, None);
                // A next build waits for the floor, so a number the refusal
                // shows as free does not raise it.
                if !matches!(
                    outcome,
                    SubmissionOutcome::Rejected {
                        sequence_unused: true,
                        ..
                    }
                ) {
                    self.record_floor(intent).await;
                }
                self.tombstone_approval(intent);
            }
            SubmissionOutcome::NotSent { code, .. } => {
                if self.is_exposed(&intent.envelope_hash) {
                    self.end_sent_attempt(intent, Some(code));
                    self.record_floor(intent).await;
                    self.tombstone_approval(intent);
                } else {
                    self.report_not_sent(intent, code);
                }
            }
        }
    }
}

impl WalletSubmissionRecorder<'_> {
    /// An attached attempt needs its receipt for operator clear after consumption.
    fn report_not_sent(&self, intent: &SubmissionIntent, code: &str) {
        if self.operation.is_some() {
            return self.end_sent_attempt(intent, Some(code));
        }
        self.close_unsent_records(intent, UnwoundAfter::Reservation, code, None);
        self.remove_receipt(intent, ReceiptStore::abandon_unsent);
    }
}

impl WalletSubmissionRecorder<'_> {
    /// Ends a sent or exposed submission's attached operation attempt as
    /// `SentOutcomeUnknown` with its transaction hash: only the recovery
    /// passes settle what the network did with the bytes.
    fn end_sent_attempt(&self, intent: &SubmissionIntent, code: Option<&str>) {
        self.end_attempt(AttemptEnd::SentOutcomeUnknown {
            code: code.map(str::to_owned),
            tx_hash: stellar_agent_core::hex::decode_hex32(&intent.tx_hash).ok(),
        });
    }
}

impl WalletSubmissionRecorder<'_> {
    /// Records local exposure and its transaction hash for later refusal handling.
    fn mark_exposed(&self, envelope_hash: &str, tx_hash: &str) {
        self.exposed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(envelope_hash.to_owned(), tx_hash.to_owned());
    }

    /// Reports whether this recorder has marked the envelope exposed.
    fn is_exposed(&self, envelope_hash: &str) -> bool {
        self.exposed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(envelope_hash)
    }

    /// Returns the transaction hash recorded for a locally exposed envelope.
    fn exposed_tx_hash(&self, envelope_hash: &str) -> Option<String> {
        self.exposed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(envelope_hash)
            .cloned()
    }

    /// Attempts reservation recording for an exposed intent and logs nonduplicate failures.
    fn record_exposed_reservation(&self, intent: &SubmissionIntent, linked: Option<&str>) {
        if self.window_entries.is_empty() {
            return;
        }
        let recorded = match linked {
            Some(id) => self.window.record_pending_linked(
                self.profile,
                &self.window_entries,
                &self.reservation(intent),
                id,
            ),
            None => self.window.record_pending(
                self.profile,
                &self.window_entries,
                &self.reservation(intent),
            ),
        };
        if let Err(error) = recorded
            && !matches!(error, WindowStoreError::DuplicateReservation)
        {
            tracing::warn!(
                profile = %self.profile_name,
                tool = %self.tool,
                ?error,
                "submission record: exposed reservation could not be written"
            );
        }
    }

    /// Attempts the unknown operation outcome and the approval consumption after exposure.
    ///
    /// The receipt needs no change here. The claim of an exposed submission wrote
    /// it as submitted. After a consumption whose receipt mark failed, the
    /// approval repair reads the exposure from the ended attempt and tries the
    /// mark again. An approval that a canonical retry still needs stays.
    /// `code` is the wire code the operation attempt records for the refusal.
    fn retain_exposed_refusal(&self, intent: &SubmissionIntent, code: Option<&str>) {
        self.end_sent_attempt(intent, code);
        self.tombstone_approval(intent);
    }

    /// Retains an exposed refusal or unwinds the records reached before exposure.
    fn settle_pre_send_refusal(
        &self,
        intent: &SubmissionIntent,
        reached: UnwoundAfter,
        code: &str,
        unsent: Option<crate::policy_state::UnsentReservation>,
        exposed: bool,
    ) {
        if exposed {
            drop(unsent);
            self.retain_exposed_refusal(intent, None);
        } else {
            self.end_unsent_attempt(code);
            self.unwind_releasing(intent, reached, code, unsent);
        }
    }

    /// Coordinates persistence and refusal ownership before submission can send.
    fn pre_send_inner(
        &self,
        intent: &SubmissionIntent,
        action: AccountingAction<'_>,
    ) -> Result<(), AuthorizedPathError> {
        let (linked, exposed) = match &action {
            AccountingAction::Reserve { linked, exposed } => (*linked, *exposed),
            AccountingAction::Consume { .. } => (None, false),
        };
        let consuming = matches!(action, AccountingAction::Consume { .. });
        let scope = if consuming {
            self.window
                .require_chain_scope(self.profile, &intent.chain_scope)
        } else {
            self.require_submission_scope(intent)
        };
        if let Err(error) = scope {
            let refusal = reservation_refusal(error, intent);
            if exposed {
                self.end_sent_attempt(intent, Some(refusal.code()));
                self.tombstone_approval(intent);
            } else {
                self.end_unsent_attempt(refusal.code());
            }
            return Err(refusal.into());
        }
        if exposed {
            self.mark_exposed(&intent.envelope_hash, &intent.tx_hash);
        }
        if !exposed && let Err(error) = self.require_anchor_before_row() {
            self.end_unsent_attempt(error.code());
            return Err(error.into());
        }
        if let Err(error) = self.claim_receipt(intent, exposed) {
            if exposed {
                self.record_exposed_reservation(intent, linked);
                if !matches!(
                    error,
                    WalletError::Submission(SubmissionError::TxAlreadySubmitted { .. })
                ) && self.require_anchor_before_row().is_ok()
                {
                    let _ = self.write_pending_row(intent);
                }
                self.end_sent_attempt(intent, None);
                self.tombstone_approval(intent);
            } else {
                self.end_unsent_attempt(error.code());
            }
            return Err(error.into());
        }
        #[cfg(test)]
        if !consuming {
            destination_record_cut(1)?;
        }
        if consuming || !self.window_entries.is_empty() {
            self.window_precheck(intent, linked.is_some(), exposed)?;
        }
        if exposed && let Err(error) = self.require_anchor_before_row() {
            self.record_exposed_reservation(intent, linked);
            self.retain_exposed_refusal(intent, None);
            return Err(error.into());
        }
        let accounted = match action {
            AccountingAction::Reserve { linked, exposed } => match self.write_pending_row(intent) {
                Ok(anchor) => self.reserve_submission(intent, linked, exposed, anchor),
                Err(error) => {
                    if exposed {
                        self.record_exposed_reservation(intent, linked);
                    }
                    Err((error.into(), UnwoundAfter::Receipt, None))
                }
            },
            AccountingAction::Consume {
                writer,
                authorization_id,
                envelope_hash,
                tx_hash,
                expect,
            } => match self.write_pending_row_with_facts(writer, intent) {
                Ok(Some(audit)) => self.consume_submission(
                    intent,
                    writer,
                    authorization_id,
                    envelope_hash,
                    tx_hash,
                    &expect(audit),
                ),
                Ok(None) => Err((
                    AuthorizedPathError::Refused(CheckedPrecondition::AuditNotAnchored),
                    UnwoundAfter::PendingRow,
                    None,
                )),
                Err((error, reached)) => Err((error.into(), reached, None)),
            },
        };
        let unsent = match accounted {
            Ok(unsent) => unsent,
            Err((error, reached, unsent)) => {
                self.settle_pre_send_refusal(
                    intent,
                    reached,
                    presend_refusal_code(&error),
                    unsent,
                    exposed,
                );
                return Err(error);
            }
        };
        #[cfg(test)]
        destination_record_cut(if consuming { 3 } else { 2 })?;
        if let Err(error) = self.mark_submitted(&intent.envelope_hash, ReceiptStore::mark_submitted)
        {
            let refusal = receipt_store_refusal(&error);
            // The consumption already recorded the exposure of an attached attempt.
            if exposed || (consuming && self.operation.is_some()) {
                self.retain_exposed_refusal(intent, Some(refusal.code()));
            } else {
                self.end_unsent_attempt(refusal.code());
                self.unwind_releasing(intent, UnwoundAfter::Reservation, refusal.code(), unsent);
            }
            return Err(refusal.into());
        }
        // The bytes may leave from here on, so the proof ends here.
        drop(unsent);
        #[cfg(feature = "test-hooks")]
        after_receipt_mark(self, intent);
        Ok(())
    }

    /// Reserves ordinary bytes and checks ownership before an anchor refusal.
    fn reserve_submission(
        &self,
        intent: &SubmissionIntent,
        linked: Option<&str>,
        exposed: bool,
        anchor: AnchorAfterRow,
    ) -> Result<Option<crate::policy_state::UnsentReservation>, AccountingRefusal> {
        // The proof that this call's reservation has not been sent. It is a
        // local of this call: only the coordinator's unwind can use it.
        let mut unsent = None;
        if self.window_entries.is_empty() {
            // The receipt gate recorded a new receipt, so no other receipt
            // carries this hash. An older stateful policy can still have a
            // reservation for it. Unexposed cleanup attempts to close the row.
            if let AnchorAfterRow::Behind(refusal) = anchor {
                return Err((refusal.into(), UnwoundAfter::PendingRow, None));
            }
        } else {
            let recorded = match linked {
                Some(id) => self.window.record_pending_linked(
                    self.profile,
                    &self.window_entries,
                    &self.reservation(intent),
                    id,
                ),
                None if exposed => self.window.record_pending(
                    self.profile,
                    &self.window_entries,
                    &self.reservation(intent),
                ),
                None => self
                    .window
                    .record_pending_unsent(
                        self.profile,
                        &self.window_entries,
                        &self.reservation(intent),
                    )
                    .map(|(outcome, proof)| {
                        unsent = Some(proof);
                        outcome
                    }),
            };
            if let Err(e) = recorded {
                // A duplicate found under the lock is a resend of bytes another
                // process reserved between the check above and this write. The
                // pending row just written names the same envelope hash as that
                // submission's and stays open with it. Other unexposed refusals
                // attempt to close the row even when the duplicate check has
                // not run. Exposed refusals retain the row.
                let reached = match e {
                    WindowStoreError::DuplicateReservation => UnwoundAfter::Receipt,
                    _ => UnwoundAfter::PendingRow,
                };
                let refusal = signing_reservation_refusal(e, intent, linked.is_some());
                return Err((refusal.into(), reached, None));
            }
            // The reservation's duplicate check under the window lock found
            // no record carrying this hash, so the reservation and the row are
            // this submission's. An unexposed refusal attempts their cleanup;
            // an exposed refusal retains them.
            if let AnchorAfterRow::Behind(refusal) = anchor {
                return Err((refusal.into(), UnwoundAfter::Reservation, unsent));
            }
        }

        Ok(unsent)
    }

    /// Consumes checked ledger inputs with writer before window for operation exposure.
    #[allow(
        clippy::too_many_arguments,
        reason = "checked submission identity and accounting facts"
    )]
    fn consume_submission(
        &self,
        intent: &SubmissionIntent,
        writer: &AuditWriterHandle,
        authorization_id: crate::checked::AuthorizationId,
        envelope_hash: [u8; 32],
        tx_hash: [u8; 32],
        expect: &crate::policy_state::ConsumeExpect,
    ) -> Result<Option<crate::policy_state::UnsentReservation>, AccountingRefusal> {
        #[cfg(test)]
        if let Some(hook) = BEFORE_AUTHORIZED_CONSUME.take() {
            hook();
        }
        let binding = ConsumptionBinding::Transaction(SubmissionBinding {
            chain_scope: Some(intent.chain_scope),
            destinations: (&intent.destinations).into(),
            fee_bump: None,
            envelope_hash,
            tx_hash,
            source: intent.source.clone(),
            sequence: intent.sequence,
            max_time: intent.max_time,
            pending_since_ms: self.now_ms,
            submission_ledger: intent.submission_ledger,
            submission_anchor: intent.submission_anchor.clone().map(Box::new),
        });
        let consumed = match self.operation {
            Some(attempt) => {
                let mut guard = match lock_audit(writer) {
                    Ok(guard) => guard,
                    Err(error) => {
                        return Err((error.into(), UnwoundAfter::PendingRow, None));
                    }
                };
                self.window.consume_authorization_unsent(
                    self.profile,
                    authorization_id,
                    expect,
                    &binding,
                    Some(ConsumptionExposure {
                        operation_id: attempt.operation_id,
                        attempt_index: attempt.attempt_index,
                        identity: ExposureIdentity::Classic {
                            envelope_sha256: envelope_hash,
                            tx_hash,
                            sequence: intent.sequence,
                            max_time: intent.max_time,
                            receipt: intent.envelope_hash.clone(),
                        },
                        pre_exposure_ledger: self.pre_exposure_ledger,
                        source: Some(intent.source.clone()),
                        submission_ledger: Some(intent.submission_ledger),
                        audit: &mut *guard,
                        request_id: &self.request_id,
                    }),
                )
            }
            None => self.window.consume_authorization_unsent(
                self.profile,
                authorization_id,
                expect,
                &binding,
                None,
            ),
        };
        // The proof that the consumed reservation has not been sent is a
        // local of this call: only the coordinator's unwind can use it.
        let unsent = match consumed {
            Ok((_, unsent)) => unsent,
            Err(e) => {
                // A duplicate found under the lock is a resend of bytes
                // another submission reserved: its pending row names the
                // same envelope hash and stays open for that submission's
                // settlement. A prior consumption without a reservation
                // closes this resend's own row: the guarded lookup found no
                // retained original row still owed.
                let reached = match e {
                    WindowStoreError::DuplicateReservation => UnwoundAfter::Receipt,
                    _ => UnwoundAfter::PendingRow,
                };
                let refusal = consumption_refusal(e, intent);
                return Err((
                    match refusal {
                        ConsumptionRefusal::Precondition(precondition) => {
                            AuthorizedPathError::Refused(precondition)
                        }
                        ConsumptionRefusal::Error(error) => AuthorizedPathError::Wallet(error),
                    },
                    reached,
                    None,
                ));
            }
        };

        Ok(unsent)
    }
}

/// Reports a refused signed intent write through the intent error,
/// keeping a duplicate reservation as a resubmission.
fn signing_reservation_refusal(
    error: WindowStoreError,
    intent: &SubmissionIntent,
    signed_intent: bool,
) -> WalletError {
    if signed_intent && !matches!(error, WindowStoreError::DuplicateReservation) {
        crate::signed_intent::store_refusal(error)
    } else {
        reservation_refusal(error, intent)
    }
}

/// Turns a refused reservation write into the error the caller reports.
///
/// A bucket that cannot admit the spend is a policy denial, reported
/// under the wire code the gate reports for the same reason and carrying the
/// same typed reason. A window that already holds these bytes is a
/// resubmission, reported as `submission.tx_already_submitted` with the
/// transaction to reconcile. A total-budget epoch refusal keeps its
/// `policy.total_epoch_*` code. Every other refusal is a record the wallet
/// could not write, which is what `submission.record_unavailable` names. All
/// of them refuse the send.
fn reservation_refusal(error: WindowStoreError, intent: &SubmissionIntent) -> WalletError {
    if let Some(error) = error.chain_validation_error().or_else(|| {
        crate::checked::TotalEpochRefusal::from_store(&error)
            .map(|refusal| refusal.validation_error())
    }) {
        return WalletError::Validation(error);
    }
    match error {
        WindowStoreError::PolicyDenied { reason } => WalletError::PolicyDenied { reason },
        WindowStoreError::DuplicateReservation => already_submitted(intent),
        other => record_unavailable(format!(
            "the spending-window reservation could not be written: {other}"
        )),
    }
}

/// A refused consumption, as the authorized branch reports it.
#[derive(Debug)]
enum ConsumptionRefusal {
    /// The ledger refused a precondition; reported as the generic mainnet
    /// refusal, with the precondition logged.
    Precondition(CheckedPrecondition),
    /// Audit append and exposure state refusals keep their operation codes,
    /// duplicate consumptions report already submitted, and other errors are
    /// reported as `pre_send` reports a reservation refusal.
    Error(WalletError),
}

#[cfg(test)]
impl ConsumptionRefusal {
    /// The wire code the closing row of an unwound submission carries.
    fn code(&self) -> &'static str {
        match self {
            Self::Precondition(_) => authorization_refused_code(),
            Self::Error(error) => error.code(),
        }
    }
}

/// Turns a refused consumption into the refusal the caller reports.
/// Reports audit append and exposure state failures with their operation codes,
/// ledger preconditions as `Precondition`, duplicate consumptions as already
/// submitted, and other failures as reservation refusals.
fn consumption_refusal(error: WindowStoreError, intent: &SubmissionIntent) -> ConsumptionRefusal {
    if matches!(
        error,
        WindowStoreError::AuditAppendFailed { .. } | WindowStoreError::UnexpectedState { .. }
    ) && let Some(refusal) = error.operation_error()
    {
        return ConsumptionRefusal::Error(refusal);
    }
    match error {
        WindowStoreError::AuthorizationRefused { precondition } => {
            ConsumptionRefusal::Precondition(precondition)
        }
        WindowStoreError::DuplicateConsumption => {
            ConsumptionRefusal::Error(already_submitted(intent))
        }
        other => ConsumptionRefusal::Error(reservation_refusal(other, intent)),
    }
}

/// The audit facts a consumption compares, from a verified tip.
///
/// A tip the anchor does not cover after the writer's repair and drain has no
/// anchored count to compare, so it yields none and the consumption is
/// refused before it is entered.
fn covered_audit_facts(facts: VerifiedTipFacts) -> Option<AuditFacts> {
    if !facts.anchor_covers_tip {
        return None;
    }
    Some(AuditFacts {
        segment: facts.segment_start_hash,
        log_path_digest: facts.log_path_sha256,
        anchored_count: facts.entry_count,
    })
}

/// The wire code of a mainnet authorization refusal, which the closing row of
/// an unwound authorized submission carries.
fn authorization_refused_code() -> &'static str {
    WalletError::Network(NetworkError::ProtectedAuthorizationRefused).code()
}

/// Decodes a 64-character hex hash of a submission intent.
fn decode_intent_hash(hex: &str) -> Result<[u8; 32], WalletError> {
    stellar_agent_core::hex::decode_hex32(hex).map_err(|e| {
        record_unavailable(format!(
            "a submission hash is not 32 hex-encoded bytes: {e}"
        ))
    })
}

/// The refusal of a resend of bytes the wallet has already recorded: the
/// caller reconciles the transaction it names rather than sending again.
fn already_submitted(intent: &SubmissionIntent) -> WalletError {
    WalletError::Submission(SubmissionError::TxAlreadySubmitted {
        hash: intent.tx_hash.clone(),
    })
}

/// The accounting inputs of one pre-send transaction. Only the grant adapter
/// creates a submission capability after the common completion boundary.
#[derive(Clone, Copy)]
enum AccountingAction<'a> {
    Reserve {
        linked: Option<&'a str>,
        exposed: bool,
    },
    Consume {
        writer: &'a AuditWriterHandle,
        authorization_id: crate::checked::AuthorizationId,
        envelope_hash: [u8; 32],
        tx_hash: [u8; 32],
        expect: &'a dyn Fn(AuditFacts) -> crate::policy_state::ConsumeExpect,
    },
}

/// A failed accounting stage and the call-local proof available to its unwind.
type AccountingRefusal = (
    AuthorizedPathError,
    UnwoundAfter,
    Option<crate::policy_state::UnsentReservation>,
);

fn presend_refusal_code(error: &AuthorizedPathError) -> &'static str {
    match error {
        AuthorizedPathError::Refused(_) => authorization_refused_code(),
        AuthorizedPathError::Wallet(error) => error.code(),
    }
}

/// Which way a reservation is settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowSettlement {
    /// Records the primary endpoint's success report; the records stay and
    /// keep counting; the report's timestamp is not accounting authority.
    Confirm(Option<i64>),
    /// The spend did not happen; the records go.
    Release,
}

/// What the tip-anchor check right after the pending row found.
#[derive(Debug)]
enum AnchorAfterRow {
    /// The anchor covers the pending row, or there is no audit writer.
    Current,
    /// The anchor does not cover the pending row. The refusal is returned
    /// once the reservation step determines cleanup or exposed retention.
    Behind(WalletError),
}

/// The stage reached before refusal, used for cleanup only without exposure.
///
/// A refusal at the tip-anchor check before the receipt gate, or at the
/// receipt gate itself, has nothing of this attempt to undo and uses none of
/// these.
///
/// A failed row settles every pending row that carries its envelope hash.
/// On the unauthorized path, after an anchor refusal with window entries,
/// the recorder attempts to close the row only after `record_pending` succeeds.
/// Without window entries, the receipt gate records a new receipt and is the
/// only duplicate check. It does not consult a reservation from an earlier
/// stateful policy. For a `record_pending` error other than the duplicate refusal,
/// the recorder also attempts to close the row. That error can precede the
/// duplicate decision, so it does not prove exclusive ownership of the hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnwoundAfter {
    /// The receipt must be removed. A failed pending-row append leaves no
    /// row. On a duplicate reservation refusal the pending row exists and
    /// stays open for the original submission's settlement.
    Receipt,
    /// The receipt and the pending audit row exist. The recorder attempts to
    /// close the row after a prior consumption, a nonduplicate reservation or
    /// consumption error, an authorized tip error or uncovered tip, or an
    /// unauthorized anchor refusal without window entries.
    PendingRow,
    /// The receipt, the pending row, and the reservation exist: a pending row
    /// the tip anchor does not cover after the reservation was admitted, or a
    /// receipt that could not be marked submitted.
    Reservation,
}

impl WalletSubmissionRecorder<'_> {
    /// Claims the submission's receipt: the replay identity and the
    /// envelope-hash gate.
    ///
    /// An `exposed` submission has signed material out already, so its receipt
    /// is submitted from its first write.
    ///
    /// # Errors
    ///
    /// `submission.tx_already_submitted` for a pair, an approval, or bytes
    /// another receipt holds, and `submission.record_unavailable` when the
    /// receipt store fails. Exposure and its admitted charge can already exist.
    fn claim_receipt(&self, intent: &SubmissionIntent, exposed: bool) -> Result<(), WalletError> {
        // The destination is decoded from the envelope about to be sent, so
        // the receipt carries it whatever value legs the policy produced.
        let destinations = &intent.destinations;
        let protected = self.profile.protection_requirements().is_protected();
        let claim =
            |releases: Option<&dyn stellar_agent_core::profile::receipt::SequenceReleases>| {
                self.receipts.begin_submission_to(
                    if protected {
                        stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked
                    } else {
                        stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary
                    },
                    &intent.envelope_hash,
                    &intent.tx_hash,
                    &intent.source,
                    intent.sequence,
                    intent.max_time,
                    intent.submission_ledger,
                    self.approval.as_ref().map(|a| a.approval_nonce.as_str()),
                    releases,
                    destinations,
                    exposed,
                )
            };
        let outcome = if protected {
            let writer = self
                .audit
                .as_ref()
                .ok_or_else(|| record_unavailable("the receipt claim requires its audit writer"))?;
            let mut writer = lock_audit(writer)?;
            if let Some(observation) = self.observation {
                OperationRecorder::new(&self.window, self.profile, &mut *writer, &self.request_id)
                    .record_observation(observation)
                    .map_err(crate::operation_entry::operation_refusal)?;
            }
            crate::policy_state::recovery::with_sequence_releases(
                &self.window,
                self.profile,
                &writer,
                self.operation.map(|attempt| attempt.operation_id),
                |releases| claim(Some(releases)),
            )
            .map_err(crate::operation_entry::operation_refusal)?
        } else {
            claim(None)
        };
        match outcome {
            Ok(BeginSubmissionOutcome::Recorded) => Ok(()),
            Ok(
                BeginSubmissionOutcome::DuplicateSequence(existing)
                | BeginSubmissionOutcome::DuplicateApproval(existing)
                | BeginSubmissionOutcome::AlreadyPresent(existing),
            ) => Err(WalletError::Submission(
                SubmissionError::TxAlreadySubmitted {
                    hash: existing.tx_hash,
                },
            )),
            Err(e) => Err(receipt_store_refusal(&e)),
        }
    }

    /// Requires the envelope's network to agree with this submission's accounting.
    ///
    /// Without window entries, checks `intent.chain_scope` against the profile
    /// alone and leaves the window file unread. With window entries, reads and
    /// compares the authenticated window store's chain scope. Refuses with
    /// `ChainMismatch`, `ChainUnverifiable`, or the window store's read error.
    fn require_submission_scope(&self, intent: &SubmissionIntent) -> Result<(), WindowStoreError> {
        #[cfg(test)]
        if self.is_exposed(&intent.envelope_hash) && TEST_FAIL_RECHECK_SCOPE.replace(false) {
            return Err(WindowStoreError::ChainMismatch);
        }
        if self.window_entries.is_empty() {
            return intent.chain_scope.require_profile(self.profile);
        }
        self.window
            .require_chain_scope(self.profile, &intent.chain_scope)
    }

    /// Asks the window whether it already holds these signed bytes, after the
    /// receipt claim and before the pending row. An unexposed refusal undoes
    /// the receipt; an exposed refusal retains it. Neither closes the old row.
    ///
    /// The authorized path always checks, even when the recorder sizes no
    /// entries: an earlier submission can hold a reservation for these bytes.
    /// The unauthorized path checks only when its recorder sizes entries.
    ///
    /// # Errors
    ///
    /// `submission.tx_already_submitted` for held bytes, and the refusal of
    /// an unreadable window.
    fn window_precheck(
        &self,
        intent: &SubmissionIntent,
        signed_intent: bool,
        exposed: bool,
    ) -> Result<(), WalletError> {
        if !window_precheck_enabled() {
            return Ok(());
        }
        let refusal = match self
            .window
            .holds_reservation(self.profile, &intent.envelope_hash)
        {
            Ok(false) => return Ok(()),
            Ok(true) => already_submitted(intent),
            Err(e) => signing_reservation_refusal(e, intent, signed_intent),
        };
        self.settle_pre_send_refusal(intent, UnwoundAfter::Receipt, refusal.code(), None, exposed);
        Err(refusal)
    }

    /// Refuses bytes whose original pending row still owes settlement.
    ///
    /// The receipt can be lost even when the original policy had no window
    /// entries. The audit row preserves ownership in that case. The lookup
    /// reads through `writer`, the guard the caller holds through this lookup,
    /// the append, and the fresh tip read, so it sees only rows up to the
    /// writer's verified tip. A read error fails closed; neither refusal
    /// writes a closing row.
    fn settlement_precheck(
        &self,
        writer: &AuditWriter,
        intent: &SubmissionIntent,
    ) -> Result<(), WalletError> {
        #[cfg(feature = "test-hooks")]
        if SKIP_SETTLEMENT_PRECHECK.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(());
        }
        let refusal = match try_value_action_settlement(writer, &intent.envelope_hash) {
            Ok(ValueActionSettlement::Owed(_)) => already_submitted(intent),
            Ok(ValueActionSettlement::OwedWithoutLegs | ValueActionSettlement::Settled) => {
                return Ok(());
            }
            Err(error) => record_unavailable(format!("audit settlement lookup failed: {error}")),
        };
        Err(refusal)
    }

    /// Adapts a checked grant into ledger accounting and returns its completion proof.
    ///
    /// A grant that names another authorization, operation attempt, window store,
    /// profile or protections than the recorder refuses first: no attempt ends.
    /// The grant supplies the entries digest. Fresh anchored facts are read under
    /// the pending append guard, before the ledger compares the expectation.
    fn consume_for_submission<C: crate::CheckedChain>(
        &self,
        intent: &SubmissionIntent,
        grant: crate::SubmitGrant<C>,
    ) -> Result<AuthorizationConsumed, AuthorizedPathError> {
        let crate::SubmitGrant::Tx(authorization) = grant;
        authorization.check_recorder(self)?;
        let projected = self
            .sac_intent(intent)
            .inspect_err(|error| self.end_unsent_attempt(error.code()))?;
        let intent = projected.as_ref();
        let checked = (|| {
            let writer = self.audit.as_ref().ok_or(AuthorizedPathError::Refused(
                CheckedPrecondition::AuditNotAnchored,
            ))?;
            Ok::<_, AuthorizedPathError>((
                writer,
                decode_intent_hash(&intent.envelope_hash)?,
                decode_intent_hash(&intent.tx_hash)?,
            ))
        })()
        .inspect_err(|error| self.end_unsent_attempt(presend_refusal_code(error)))?;
        let (writer, envelope_hash, tx_hash) = checked;
        let content_digest =
            crate::checked::digest::content_digest(AuthorizationDomain::Transaction, &tx_hash);
        let authorization_id = authorization.id();
        let expect = |audit| {
            authorization.consume_expect(&RecomputedFacts {
                content_digest,
                entries_digest: crate::checked::digest::entries_digest(authorization.entries()),
                audit,
            })
        };
        self.pre_send_inner(
            intent,
            AccountingAction::Consume {
                writer,
                authorization_id,
                envelope_hash,
                tx_hash,
                expect: &expect,
            },
        )?;
        Ok(AuthorizationConsumed::new(
            envelope_hash,
            content_digest,
            authorization_id,
        ))
    }

    /// Checks retained settlement, appends the pending row, and reads fresh
    /// audit facts under one writer guard.
    ///
    /// `Ok(None)` is a row the anchor does not cover after the writer's own
    /// repair and drain: the row is durable and is closed by the caller's
    /// unwind.
    ///
    /// # Errors
    ///
    /// A refusal with the stage reached: receipt for a writer lock, settlement
    /// lookup, or append refusal; pending row for a failure to verify the tip.
    fn write_pending_row_with_facts(
        &self,
        writer: &AuditWriterHandle,
        intent: &SubmissionIntent,
    ) -> Result<Option<AuditFacts>, (WalletError, UnwoundAfter)> {
        self.observe_pending_writer();
        let mut guard = lock_audit(writer).map_err(|error| (error, UnwoundAfter::Receipt))?;
        self.settlement_precheck(&guard, intent)
            .map_err(|error| (error, UnwoundAfter::Receipt))?;
        self.append_pending_row(&mut guard, intent)
            .map_err(|error| {
                (
                    self.audit_refusal(error, APPEND_CONTEXT),
                    UnwoundAfter::Receipt,
                )
            })?;
        let facts = guard.verified_tip_facts().map_err(|error| {
            (
                self.audit_refusal(error, AFTER_ROW_CONTEXT),
                UnwoundAfter::PendingRow,
            )
        })?;
        #[cfg(feature = "test-hooks")]
        if UNCOVERED_AUTHORIZED_TIP.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(None);
        }
        Ok(covered_audit_facts(facts))
    }

    /// Observes the pending-writer boundary with no storage guard held.
    fn observe_pending_writer(&self) {
        #[cfg(feature = "test-hooks")]
        {
            let hook = PENDING_WRITER_HOOK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(hook) = hook {
                hook(self.profile, &self.window);
            }
        }
    }

    /// Appends the pending row of a submission.
    ///
    /// Under `test-hooks` a toggle fails the append with an I/O error before
    /// it is attempted, which stands in for a write or sync failure after
    /// which the writer still accepts the next row; the refusal it produces
    /// and the unwind above it are the production ones.
    fn append_pending_row(
        &self,
        writer: &mut AuditWriter,
        intent: &SubmissionIntent,
    ) -> Result<(), WriterError> {
        #[cfg(feature = "test-hooks")]
        if FAIL_PENDING_ROW_APPEND.load(std::sync::atomic::Ordering::Acquire) {
            return Err(WriterError::Io(std::io::Error::other(
                "the pending-row append failed",
            )));
        }
        writer.write_entry(self.pending_entry(intent))
    }

    /// Marks the receipt submitted through `mark`, which decides which receipt
    /// states it accepts.
    ///
    /// A failure here is an I/O or lock condition inside the receipt store, or
    /// a receipt that another process withdrew or settled. A test cannot
    /// provoke an I/O or lock condition between two calls the recorder makes
    /// back to back, so a toggle stands in for it. The refusal it produces and
    /// the unwind above it are the production ones.
    fn mark_submitted(
        &self,
        envelope_hash: &str,
        mark: fn(&ReceiptStore, &str) -> Result<(), ReceiptStoreError>,
    ) -> Result<(), ReceiptStoreError> {
        #[cfg(feature = "test-hooks")]
        if FAIL_MARK_SUBMITTED.load(std::sync::atomic::Ordering::Acquire) {
            return Err(ReceiptStoreError::WriterLocked);
        }
        #[cfg(test)]
        if TEST_FAIL_MARK_SUBMITTED.get() {
            return Err(ReceiptStoreError::WriterLocked);
        }
        mark(&self.receipts, envelope_hash)
    }

    /// Undoes what `pre_send` wrote for a submission that was never sent.
    ///
    /// A retry rebuilds at the same sequence, so the records this
    /// attempt wrote have to go: a receipt left behind would refuse the retry
    /// as a duplicate, and a reservation left behind would count a spend that
    /// never happened against the operator's caps.
    ///
    /// Every step is best-effort and logged: the release, the closing row,
    /// and the receipt removal are each attempted whether or not the one
    /// before it succeeded. The receipt is removed last, because it is the
    /// record the other two are keyed to. `code` is the wire code of the
    /// refusal that stopped the submission; the row that closes out the
    /// pending row carries it, so the audit log names a cap refusal as the
    /// policy denial it is and an uncovered row as
    /// `submission.record_unavailable`. The closing row takes the writer guard
    /// again, so no caller holds it here, and it is a plain append: it lands
    /// during an anchor outage too.
    fn unwind_releasing(
        &self,
        intent: &SubmissionIntent,
        reached: UnwoundAfter,
        code: &str,
        unsent: Option<crate::policy_state::UnsentReservation>,
    ) {
        self.close_unsent_records(intent, reached, code, unsent);
        self.remove_receipt(intent, ReceiptStore::abandon_pre_submit);
    }

    /// The release and the closing row of [`Self::unwind_releasing`], for the stages
    /// `reached` names.
    fn close_unsent_records(
        &self,
        intent: &SubmissionIntent,
        reached: UnwoundAfter,
        code: &str,
        unsent: Option<crate::policy_state::UnsentReservation>,
    ) {
        if reached == UnwoundAfter::Reservation {
            self.settle_window(intent, WindowSettlement::Release, unsent);
        }
        if matches!(
            reached,
            UnwoundAfter::PendingRow | UnwoundAfter::Reservation
        ) {
            // The pending row is in an append-only log and cannot be taken
            // back, so it is closed out instead.
            self.write_failed_row(intent, code);
        }
    }

    /// Removes the receipt of an unsent submission through `abandon`, which
    /// decides which receipt states it removes.
    fn remove_receipt(
        &self,
        intent: &SubmissionIntent,
        abandon: fn(&ReceiptStore, &str) -> Result<(), ReceiptStoreError>,
    ) {
        if let Err(e) = abandon(&self.receipts, &intent.envelope_hash) {
            tracing::warn!(
                profile = %self.profile_name,
                tool = %self.tool,
                error = %e,
                "submission record: the receipt for an unsent submission could not be removed; \
                 its sequence stays held until an operator clears it"
            );
        }
    }

    fn finalize_receipt(
        &self,
        intent: &SubmissionIntent,
        status: ReceiptStatus,
        ledger: Option<u32>,
    ) {
        if let Err(e) =
            self.receipts
                .finalize_to(&intent.envelope_hash, status, ledger, &intent.destinations)
        {
            tracing::warn!(
                profile = %self.profile_name,
                tool = %self.tool,
                error = %e,
                "submission record: receipt finalize failed; the receipt still reports pending"
            );
        }
    }

    fn write_failed_row(&self, intent: &SubmissionIntent, code: &str) {
        self.write_outcome_row(AuditEntry::new_value_action_failed(
            self.tool,
            self.chain_id.clone(),
            self.legs.clone(),
            redact_tx_hash(&intent.tx_hash),
            code,
            self.policy_decision.clone(),
            Some(intent.envelope_hash.clone()),
            self.nonce_id.clone(),
            self.approval
                .as_ref()
                .map(|approval| approval.approval_nonce.clone()),
            &self.request_id,
        ));
    }

    /// Settles the window records of `intent`. A release with `unsent`, the
    /// proof of the call that reserved them, also releases their
    /// total-budget debits; every other release keeps those debits.
    /// A matching proof takes precedence over empty recorder entries.
    fn settle_window(
        &self,
        intent: &SubmissionIntent,
        settlement: WindowSettlement,
        unsent: Option<crate::policy_state::UnsentReservation>,
    ) {
        let unsent = unsent.filter(|unsent| unsent.id() == intent.envelope_hash);
        if self.window_entries.is_empty() && unsent.is_none() {
            return;
        }
        let result = match settlement {
            WindowSettlement::Confirm(created_at) => {
                self.window
                    .confirm(self.profile, &intent.envelope_hash, created_at)
            }
            WindowSettlement::Release => match unsent {
                Some(unsent) => self.window.release_unsent(self.profile, unsent),
                None => self
                    .window
                    .pre_exposure_cancellation(self.profile, &intent.envelope_hash)
                    .and_then(|decision| {
                        self.window
                            .apply_accounting_decision(self.profile, decision)
                            .map(|_| ())
                    }),
            },
        };
        if let Err(e) = result {
            tracing::warn!(
                profile = %self.profile_name,
                tool = %self.tool,
                error = ?e,
                settlement = ?settlement,
                "submission record: window reservation settle failed; the reservation stands \
                 until reconciliation"
            );
        }
    }
}

/// A callback every successful submission runs right after its receipt is
/// marked submitted and its pre-send proof has ended, so a test can report on
/// the same recorder before the call returns.
///
/// Only compiled when the `test-hooks` Cargo feature is enabled. Never include
/// `test-hooks` in production or release builds.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub type AfterReceiptMarkHook = std::sync::Arc<
    dyn for<'r, 'p> Fn(&'r WalletSubmissionRecorder<'p>, &SubmissionIntent) + Send + Sync,
>;

/// The installed [`AfterReceiptMarkHook`], if any.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub static AFTER_RECEIPT_MARK_HOOK: Mutex<Option<AfterReceiptMarkHook>> = Mutex::new(None);

#[cfg(feature = "test-hooks")]
fn after_receipt_mark(recorder: &WalletSubmissionRecorder<'_>, intent: &SubmissionIntent) {
    let hook = AFTER_RECEIPT_MARK_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if let Some(hook) = hook {
        hook(recorder, intent);
    }
}

/// Forces the `mark_submitted` step of `pre_send` to fail, so the unwind that
/// follows it is reachable from a test.
///
/// Only compiled when the `test-hooks` Cargo feature is enabled. Never include
/// `test-hooks` in production or release builds.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub static FAIL_MARK_SUBMITTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Forces the pending-row append of any submission to fail while
/// the writer still accepts the next row, so the unwind that follows it is
/// observable from a test.
///
/// Only compiled when the `test-hooks` Cargo feature is enabled. Never include
/// `test-hooks` in production or release builds.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub static FAIL_PENDING_ROW_APPEND: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Skips the window pre-check so tests reach its in-lock duplicate backstop.
///
/// Only compiled when the `test-hooks` Cargo feature is enabled. Never include
/// `test-hooks` in production or release builds.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub static SKIP_WINDOW_PRECHECK: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Skips the retained settlement lookup to exercise reservation ownership
/// and the consumption backstop independently.
///
/// Only compiled when the `test-hooks` Cargo feature is enabled. Never include
/// `test-hooks` in production or release builds.
#[cfg(feature = "test-hooks")]
static SKIP_SETTLEMENT_PRECHECK: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Reports an authorized pending row's tip facts as uncovered after the initial
/// anchor check, so tests can exercise the pending-row unwind.
///
/// Only compiled when the `test-hooks` Cargo feature is enabled. Never include
/// `test-hooks` in production or release builds.
#[cfg(feature = "test-hooks")]
static UNCOVERED_AUTHORIZED_TIP: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Whether the recorder checks for held bytes before writing its pending row.
#[cfg(feature = "test-hooks")]
fn window_precheck_enabled() -> bool {
    !SKIP_WINDOW_PRECHECK.load(std::sync::atomic::Ordering::Acquire)
}

/// Whether the recorder checks for held bytes before writing its pending row.
#[cfg(not(feature = "test-hooks"))]
fn window_precheck_enabled() -> bool {
    true
}

/// The refusal context for a tip anchor that cannot be repaired before the
/// pending row.
const BEFORE_ROW_CONTEXT: &str = "the audit log is not ready for the pending value-action row";

/// The refusal context for a pending row that could not be appended.
const APPEND_CONTEXT: &str = "the pending value-action row could not be appended";

/// The refusal context for a pending row the tip anchor does not cover.
const AFTER_ROW_CONTEXT: &str =
    "the pending value-action row is not covered by the audit tip anchor";

/// Takes the audit writer's guard, refusing on a poisoned mutex.
fn lock_audit(writer: &AuditWriterHandle) -> Result<MutexGuard<'_, AuditWriter>, WalletError> {
    writer.lock().map_err(|_| {
        record_unavailable(
            "the audit writer mutex is poisoned, so the submission cannot be recorded",
        )
    })
}

/// Refuses a submission that cannot be recorded durably.
pub fn record_unavailable(detail: impl Into<String>) -> WalletError {
    WalletError::Submission(SubmissionError::RecordUnavailable {
        detail: detail.into(),
    })
}

/// Maps a receipt-store failure to the refusal it causes.
fn receipt_store_refusal(e: &ReceiptStoreError) -> WalletError {
    record_unavailable(format!("the submission receipt could not be written: {e}"))
}

#[cfg(test)]
thread_local! {
    static DESTINATION_RECORD_CUT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
    pub(crate) static TEST_FAIL_MARK_SUBMITTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TEST_FAIL_RECHECK_SCOPE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BEFORE_AUTHORIZED_CONSUME: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn destination_record_cut(point: u8) -> Result<(), WalletError> {
    if DESTINATION_RECORD_CUT.get() == point {
        DESTINATION_RECORD_CUT.set(0);
        Err(record_unavailable("interrupted submission record"))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    include!("submission_destination_tests.rs");

    /// An operator clears the receipt after the claim and before the mark.
    /// Both paths refuse, so nothing is sent, and the receipt stays cleared.
    /// Only the exposed receipt reads as submitted, because its claim wrote it so.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_receipt_cleared_before_the_mark_refuses_the_send() {
        use stellar_agent_core::policy::state_lock::lock_requests;

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for exposed in [false, true] {
            let fixture = DestinationRecorderFixture::new();
            let recorder = fixture.recorder();
            let (intent, exposure, envelope) = DestinationRecorderFixture::exposed_intent();
            // The window is locked between the claim and the mark. A request
            // before the claim finds no receipt to clear.
            let (receipts, envelope_hash) =
                (fixture.receipts.clone(), intent.envelope_hash.clone());
            let cleared = lock_requests::observe(move |_| {
                let _ = receipts.clear_by_operator(&envelope_hash);
            });
            let refusal = if exposed {
                recorder
                    .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
                    .await
            } else {
                recorder.pre_send(&intent).await
            }
            .unwrap_err();
            drop(cleared);

            assert_eq!(refusal.code(), "submission.record_unavailable");
            let message = refusal.message();
            assert!(
                message.contains("from 'cleared_by_operator' to 'submitted'"),
                "{message}"
            );
            let receipt = fixture
                .receipts
                .get(&intent.envelope_hash)
                .unwrap()
                .unwrap();
            assert_eq!(receipt.status, ReceiptStatus::ClearedByOperator);
            assert_eq!(receipt.submitted, exposed);
        }
    }

    #[test]
    fn receipt_store_refusal_keeps_code_without_paths() {
        use stellar_agent_test_support::rejected_value::assert_no_marker_in_text;

        let path = std::path::PathBuf::from("/private-wallet-marker/receipts/private-profile.json");
        for (error, expected) in [
            (
                ReceiptStoreError::Io {
                    path: path.clone(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "private-source-marker",
                    ),
                },
                "the submission could not be durably recorded, so nothing was sent: the submission receipt could not be written: receipt store I/O error: PermissionDenied",
            ),
            (
                ReceiptStoreError::Json {
                    path: path.clone(),
                    detail: "is not valid JSON (line 1, column 2)".to_owned(),
                },
                "the submission could not be durably recorded, so nothing was sent: the submission receipt could not be written: receipt store JSON error: the store is not valid JSON (line 1, column 2)",
            ),
        ] {
            let refusal = receipt_store_refusal(&error);
            assert!(matches!(
                refusal,
                WalletError::Submission(SubmissionError::RecordUnavailable { .. })
            ));
            assert_eq!(refusal.code(), "submission.record_unavailable");
            assert_eq!(refusal.message(), expected);
            for marker in [
                "private-wallet-marker",
                "private-profile.json",
                "private-source-marker",
            ] {
                assert_no_marker_in_text(&refusal.message(), marker);
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn receipt_failure_logs_omit_paths() {
        use stellar_agent_test_support::log_capture::WarningCapture;
        use stellar_agent_test_support::rejected_value::assert_no_marker_in_text;

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let fixture = DestinationRecorderFixture::new();
        let recorder = fixture.recorder();
        let intent = DestinationRecorderFixture::intent(PaymentDestinations::None);
        recorder.claim_receipt(&intent, false).unwrap();
        let path = fixture.receipts.file_path().unwrap();
        std::fs::write(&path, b"{ invalid receipt contents").unwrap();

        let (capture, _guard) = WarningCapture::capture(None);
        recorder.remove_receipt(&intent, ReceiptStore::abandon_pre_submit);
        recorder.finalize_receipt(&intent, ReceiptStatus::Success, Some(1001));

        let warnings = capture.seen();
        for message in [
            "submission record: the receipt for an unsent submission could not be removed; its sequence stays held until an operator clears it",
            "submission record: receipt finalize failed; the receipt still reports pending",
        ] {
            let warning = warnings
                .iter()
                .find(|fields| fields.get("message").is_some_and(|value| value == message))
                .expect(message);
            let fields = serde_json::to_string(warning).unwrap();
            for marker in [
                fixture.dir.path().to_str().unwrap(),
                path.file_name().unwrap().to_str().unwrap(),
                "invalid receipt contents",
            ] {
                assert_no_marker_in_text(&fields, marker);
            }
            assert!(warning["error"].starts_with("receipt store JSON error: the store "));
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn linked_precheck_refusal_preserves_intent_mapping() {
        use stellar_agent_core::policy::v1::{CheckedSizing, SizingBasis};
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let fx = DestinationRecorderFixture::new();
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let armed = Arc::new(AtomicBool::new(false));
        let active = armed.clone();
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let path = fx.window.path().to_owned();
        stellar_agent_test_support::keyring_mock::install_with_read_hooks(vec![
            stellar_agent_test_support::keyring_mock::ReadHook::new(
                &fx.profile.policy_window_state_key_id.service,
                &fx.profile.policy_window_state_key_id.account,
                Arc::new(move || {
                    // The scope recheck has read its bytes; precheck reads the damaged file next.
                    if active.load(Ordering::SeqCst) && count.fetch_add(1, Ordering::SeqCst) == 2 {
                        std::fs::write(&path, b"unreadable test window").unwrap();
                    }
                }),
            ),
        ])
        .unwrap();
        let mut recorder = fx.recorder();
        let writer = Arc::new(Mutex::new(
            AuditWriter::open(fx.profile.audit_log_path.clone(), None).unwrap(),
        ));
        recorder.audit = Some(writer.clone());
        recorder.signing_sizing = Some(
            CheckedSizing::for_test(SizingBasis::MeasuredValue, recorder.window_entries.clone())
                .unwrap(),
        );
        let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
        let plan = crate::signed_intent::test_helpers::with_legs(&plan, &recorder.window_entries);
        let exposure = recorder.admit_signed_intent(&plan).await.unwrap().expose();
        let facts =
            crate::BindFacts::from_envelope(&envelope, &fx.profile.network_passphrase).unwrap();
        let mut intent = DestinationRecorderFixture::intent(PaymentDestinations::None);
        intent.envelope_hash = facts.envelope_hash;
        intent.tx_hash = facts.tx_hash;
        (intent.source, intent.sequence) = crate::submit::replay_identity(&envelope).unwrap();
        armed.store(true, Ordering::SeqCst);
        let error = recorder
            .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
            .await
            .unwrap_err();
        assert!(requests.load(Ordering::SeqCst) >= 3);
        assert_eq!(
            error.code(),
            crate::signed_intent::unavailable("window_unavailable").code()
        );
        assert!(
            fx.receipts
                .get(&intent.envelope_hash)
                .unwrap()
                .unwrap()
                .submitted
        );
        assert!(
            stellar_agent_core::audit_log::test_helpers::verified_audit_entries(&writer).is_empty(),
            "precheck refusal writes no audit entry"
        );
    }

    #[cfg(feature = "test-hooks")]
    #[tokio::test]
    #[serial_test::serial]
    async fn linked_accounting_refusal_preserves_intent_mapping() {
        use stellar_agent_core::policy::v1::{CheckedSizing, SizingBasis};
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let fx = DestinationRecorderFixture::new();
        let mut recorder = fx.recorder();
        let writer = Arc::new(Mutex::new(
            AuditWriter::open(fx.profile.audit_log_path.clone(), None).unwrap(),
        ));
        recorder.audit = Some(writer.clone());
        recorder.signing_sizing = Some(
            CheckedSizing::for_test(SizingBasis::MeasuredValue, recorder.window_entries.clone())
                .unwrap(),
        );
        let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
        let plan = crate::signed_intent::test_helpers::with_legs(&plan, &recorder.window_entries);
        let exposure = recorder.admit_signed_intent(&plan).await.unwrap().expose();
        let facts =
            crate::BindFacts::from_envelope(&envelope, &fx.profile.network_passphrase).unwrap();
        let mut intent = DestinationRecorderFixture::intent(PaymentDestinations::None);
        intent.envelope_hash = facts.envelope_hash;
        intent.tx_hash = facts.tx_hash;
        (intent.source, intent.sequence) = crate::submit::replay_identity(&envelope).unwrap();
        let failure = Arc::new(Mutex::new(None));
        let slot = failure.clone();
        let observer = observe_pending_writer_for_test(Arc::new(move |_, _| {
            *slot.lock().unwrap() = Some(crate::policy_state::store::fail_store_writes());
        }));
        let error = recorder
            .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
            .await
            .unwrap_err();
        drop(observer);
        drop(failure.lock().unwrap().take());
        assert_eq!(
            error.code(),
            crate::signed_intent::unavailable("window_unavailable").code()
        );
        assert!(
            fx.receipts
                .get(&intent.envelope_hash)
                .unwrap()
                .unwrap()
                .submitted
        );
        assert!(writer.try_lock().is_ok());
        let memory = stellar_agent_core::policy::v1::criteria::state_store::PolicyStateStore::new();
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        fx.window
            .load_into_at("destinations", &fx.profile, &memory, now)
            .unwrap();
        assert_eq!(
            memory
                .query_window(recorder.window_entries[0].key(), now)
                .unwrap(),
            (7, 1)
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn ordinary_uncovered_row_releases_only_owned_records() {
        use stellar_agent_core::audit_log::schema::EventKind;
        use stellar_agent_core::audit_log::tip_anchor::{InMemoryTipAnchorStore, KeyedAuditAccess};
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for entries in [false, true] {
            let fx = DestinationRecorderFixture::new();
            let anchors = Arc::new(InMemoryTipAnchorStore::new());
            let writer = Arc::new(Mutex::new(
                AuditWriter::open(
                    fx.profile.audit_log_path.clone(),
                    Some(KeyedAuditAccess::new(
                        zeroize::Zeroizing::new([0x5c; 32]),
                        anchors.clone(),
                    )),
                )
                .unwrap(),
            ));
            let mut recorder = fx.recorder();
            if !entries {
                recorder.window_entries.clear();
            }
            recorder.audit = Some(writer.clone());
            let intent = DestinationRecorderFixture::intent(PaymentDestinations::None);
            anchors.fail_next_writes(64);
            let error = recorder.pre_send(&intent).await.unwrap_err();
            assert_eq!(error.code(), "submission.record_unavailable");
            assert!(error.message().contains(AFTER_ROW_CONTEXT));
            assert!(fx.receipts.get(&intent.envelope_hash).unwrap().is_none());
            assert!(
                fx.window
                    .pending_reservations(&fx.profile)
                    .unwrap()
                    .is_empty()
            );
            let rows = stellar_agent_core::audit_log::test_helpers::verified_audit_entries(&writer);
            assert!(
                rows.iter()
                    .any(|r| matches!(r.event_kind, EventKind::ValueActionFailed { .. })),
                "the owned pending row closes"
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn bound_scope_recheck_retains_charges_and_consumes_approval() {
        use stellar_agent_core::approval::{ApprovalKind, PendingApproval, PendingApprovalStore};
        use stellar_agent_core::policy::v1::{CheckedSizing, SizingBasis};
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                TEST_FAIL_RECHECK_SCOPE.set(false);
            }
        }
        let _reset = Reset;
        for linked in [false, true] {
            let fx = DestinationRecorderFixture::new();
            let mut recorder = fx.recorder();
            recorder.audit = Some(Arc::new(Mutex::new(
                AuditWriter::open(fx.profile.audit_log_path.clone(), None).unwrap(),
            )));
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let plan =
                crate::signed_intent::test_helpers::with_legs(&plan, &recorder.window_entries);
            recorder.signing_sizing = Some(
                CheckedSizing::for_test(
                    SizingBasis::MeasuredValue,
                    recorder.window_entries.clone(),
                )
                .unwrap(),
            );
            let exposure = if linked {
                recorder.admit_signed_intent(&plan).await.unwrap()
            } else {
                crate::IntentProof::new(None, plan)
            }
            .expose();
            let facts =
                crate::BindFacts::from_envelope(&envelope, &fx.profile.network_passphrase).unwrap();
            let mut intent = DestinationRecorderFixture::intent(PaymentDestinations::None);
            intent.envelope_hash = facts.envelope_hash;
            intent.tx_hash = facts.tx_hash;
            (intent.source, intent.sequence) = crate::submit::replay_identity(&envelope).unwrap();
            if !linked {
                recorder.record_exposed_reservation(&intent, None);
            }
            let approvals = fx.dir.path().join("approvals");
            let path = approvals.join("destinations.toml");
            let approval = PendingApproval::new_payment_pending(
                "b64".into(),
                b"scope",
                intent.source.clone(),
                7,
                "XLM".into(),
                None,
                100,
                1,
                "1000".into(),
                600_000,
            )
            .unwrap();
            let nonce = approval.approval_nonce.clone();
            let now = approval.created_at_unix_ms;
            PendingApprovalStore::open(path.clone())
                .unwrap()
                .insert(approval, now)
                .unwrap();
            recorder = recorder.with_approval(Some(ApprovalTombstone {
                store_dir: approvals,
                profile_name: "destinations".into(),
                approval_nonce: nonce.clone(),
            }));
            TEST_FAIL_RECHECK_SCOPE.set(true);
            let error = recorder
                .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
                .await
                .unwrap_err();
            assert_eq!(
                error.code(),
                reservation_refusal(WindowStoreError::ChainMismatch, &intent).code()
            );
            assert!(
                fx.receipts.get(&intent.envelope_hash).unwrap().is_none(),
                "scope refusal claims no receipt"
            );
            assert!(
                matches!(
                    PendingApprovalStore::open(path)
                        .unwrap()
                        .get(&nonce)
                        .unwrap()
                        .kind,
                    ApprovalKind::Consumed { .. }
                ),
                "exposed scope refusal consumes approval"
            );
            let memory =
                stellar_agent_core::policy::v1::criteria::state_store::PolicyStateStore::new();
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            fx.window
                .load_into_at("destinations", &fx.profile, &memory, now)
                .unwrap();
            assert_eq!(
                memory
                    .query_window(recorder.window_entries[0].key(), now)
                    .unwrap(),
                (7, 1),
                "exposed charges remain"
            );
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_ledger_accounting_uses_shared_stages_on_both_chains() {
        checked_ledger_accounting_case("checked-storage");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_binding_source() {
        checked_ledger_accounting_case("binding_source");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_binding_envelope() {
        checked_ledger_accounting_case("binding_envelope");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_binding_transaction() {
        checked_ledger_accounting_case("binding_transaction");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_binding_chain() {
        checked_ledger_accounting_case("binding_chain");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_binding_destinations() {
        checked_ledger_accounting_case("binding_destinations");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_binding_max_time() {
        checked_ledger_accounting_case("binding_max_time");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_binding_recorded_time() {
        checked_ledger_accounting_case("binding_recorded_time");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_binding_ledger() {
        checked_ledger_accounting_case("binding_ledger");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_operation_identity() {
        checked_ledger_accounting_case("operation_identity");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_operation_metadata() {
        checked_ledger_accounting_case("operation_metadata");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_operation_request() {
        checked_ledger_accounting_case("operation_request");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_operation_envelope() {
        checked_ledger_accounting_case("operation_envelope");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_operation_transaction() {
        checked_ledger_accounting_case("operation_transaction");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_operation_max_time() {
        checked_ledger_accounting_case("operation_max_time");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_operation_receipt() {
        checked_ledger_accounting_case("operation_receipt");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_operation_source() {
        checked_ledger_accounting_case("operation_source");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn checked_presend_operation_ledger() {
        checked_ledger_accounting_case("operation_ledger");
    }

    struct RecordingFloor(Mutex<Option<(String, i64)>>);

    #[async_trait::async_trait]
    impl SequenceFloorHook for RecordingFloor {
        async fn floor(&self, _account_id: &str) -> Option<i64> {
            None
        }

        async fn record_confirmed(&self, account_id: &str, consumed_sequence: i64) {
            *self.0.lock().unwrap() = Some((account_id.to_owned(), consumed_sequence));
        }
    }

    struct CheckedRecorderFixture {
        chain: stellar_agent_core::profile::caip2::Caip2,
        anchors: Arc<stellar_agent_core::audit_log::tip_anchor::InMemoryTipAnchorStore>,
        ledger: crate::policy_state::ledger::tests::Ledger,
        writer: AuditWriterHandle,
        recorded: AuditFacts,
        intent: SubmissionIntent,
        envelope_hash: [u8; 32],
        tx_hash: [u8; 32],
        request: crate::policy_state::ledger::MintRequest,
        minted: crate::policy_state::ledger::MintedRecord,
        attempt: Option<OperationAttempt>,
        receipts: ReceiptStore,
        request_id: String,
    }

    impl CheckedRecorderFixture {
        #[allow(clippy::panic, reason = "checked fixture assertions")]
        fn new(
            chain: stellar_agent_core::profile::caip2::Caip2,
            protected: bool,
            request_id: &str,
            with_entries: bool,
            with_operation: bool,
        ) -> Self {
            use crate::policy_state::DomainBinding;
            use crate::policy_state::ledger::tests::Ledger;
            use stellar_agent_core::audit_log::tip_anchor::{
                InMemoryTipAnchorStore, KeyedAuditAccess,
            };
            use stellar_agent_core::policy::v1::criteria::state_store::{
                StateKey, WindowEntry, WindowLimit,
            };

            let anchors = Arc::new(InMemoryTipAnchorStore::new());
            let ledger = Ledger::on_chain(chain, protected);
            let writer = Arc::new(Mutex::new(
                AuditWriter::open(
                    ledger.profile.audit_log_path.clone(),
                    Some(KeyedAuditAccess::new(
                        zeroize::Zeroizing::new([0x5c; 32]),
                        anchors.clone(),
                    )),
                )
                .unwrap(),
            ));
            let recorded =
                covered_audit_facts(writer.lock().unwrap().verified_tip_facts().unwrap()).unwrap();
            let mut intent = DestinationRecorderFixture::intent(
                crate::submit::destination_tests::destination_provenance(),
            );
            intent.chain_scope = crate::policy_state::ChainScope::for_chain(chain);
            let unsigned =
                stellar_agent_test_support::signed_envelope::SignedTestEnvelope::builder(
                    [0x2a; 32],
                )
                .network_passphrase(chain.network_passphrase())
                .sequence(intent.sequence)
                .time_bounds(0, 1_800_000_120)
                .unsigned()
                .build();
            intent.source = unsigned.source().to_owned();
            intent.tx_hash = unsigned.tx_hash_hex().to_owned();
            intent.max_time = 1_800_000_120;
            let envelope_hash = decode_intent_hash(&intent.envelope_hash).unwrap();
            let tx_hash = decode_intent_hash(&intent.tx_hash).unwrap();
            let binding = DomainBinding::Transaction {
                unsigned_envelope_sha256: crate::operation_entry::unsigned_envelope_sha256(
                    unsigned.envelope_xdr(),
                ),
                tx_hash,
                source: intent.source.clone(),
                sequence: intent.sequence,
                max_time: None,
            };
            let holds = if with_entries {
                vec![
                    WindowEntry::new(
                        StateKey::new("ledger", 1, "total:native", 0),
                        1_800_000_000_000,
                        6,
                        WindowLimit::Total {
                            asset: "native".to_owned(),
                            max_stroops: 10,
                        },
                    )
                    .with_epoch(Some([7; 32])),
                ]
            } else {
                vec![]
            };
            let mut request = ledger.request(binding, holds);
            let handle = with_operation.then(|| {
                use crate::policy_state::{
                    BusinessId, IntentSlot, OpenOutcome, OpenRequest, OperationKind, OperationTool,
                };
                let opened = OperationRecorder::new(
                    &ledger.store,
                    &ledger.profile,
                    &mut *writer.lock().unwrap(),
                    request_id,
                )
                .open(&OpenRequest {
                    business_id: Some(BusinessId::parse("checked-operation").unwrap()),
                    tool: OperationTool::CliPay,
                    kind: OperationKind::Pay,
                    intent: IntentSlot::Envelope {
                        unsigned_envelope_sha256: crate::operation_entry::unsigned_envelope_sha256(
                            unsigned.envelope_xdr(),
                        ),
                        intent_digest: [7; 32],
                        max_time: intent.max_time,
                    },
                    envelope_xdr: Some(unsigned.envelope_xdr().to_owned()),
                    prepared_decision: None,
                    rule_ttl_ms: None,
                })
                .unwrap();
                let OpenOutcome::New(handle) = opened else {
                    panic!("new operation")
                };
                request.operation = Some(crate::operation_entry::next_attempt_link(&handle));
                handle
            });
            let minted = ledger.mint(&request).unwrap();
            let attempt = handle.as_ref().map(|handle| {
                crate::operation_entry::begin_classic_attempt(
                    &ledger.store,
                    &ledger.profile,
                    &writer,
                    request_id,
                    handle,
                    unsigned.envelope_xdr(),
                )
                .unwrap()
            });
            let receipts =
                ReceiptStore::open_at(ledger.profile.audit_log_path.parent().unwrap(), "ledger")
                    .unwrap();
            Self {
                chain,
                anchors,
                ledger,
                writer,
                recorded,
                intent,
                envelope_hash,
                tx_hash,
                request,
                minted,
                attempt,
                receipts,
                request_id: request_id.to_owned(),
            }
        }

        fn recorder(&self, deferred_approval: bool) -> WalletSubmissionRecorder<'_> {
            let recorder = WalletSubmissionRecorder::new(
                &self.ledger.profile,
                "ledger",
                "stellar_pay",
                None,
                PolicyDecision::Allow,
                vec![],
                vec![],
                self.receipts.clone(),
                self.ledger.store.clone(),
                Some(self.writer.clone()),
                None,
                self.request_id.clone(),
                1_800_000_000_000,
            )
            .with_operation(self.attempt)
            .with_pre_exposure_ledger(Some(999));
            if deferred_approval {
                recorder.with_deferred_approval(true)
            } else {
                recorder
            }
        }

        /// Runs `recorder`'s authorized accounting for the minted authorization.
        fn consume(
            &self,
            recorder: &WalletSubmissionRecorder<'_>,
        ) -> Result<(), AuthorizedPathError> {
            recorder.pre_send_inner(
                &self.intent,
                AccountingAction::Consume {
                    writer: &self.writer,
                    authorization_id: self.minted.id,
                    envelope_hash: self.envelope_hash,
                    tx_hash: self.tx_hash,
                    expect: &|audit| self.consume_expect(None, None, audit),
                },
            )
        }

        fn consume_expect(
            &self,
            chain_override: Option<stellar_agent_core::profile::caip2::Caip2>,
            digest_override: Option<[u8; 32]>,
            audit: AuditFacts,
        ) -> crate::policy_state::ledger::ConsumeExpect {
            crate::policy_state::ledger::ConsumeExpect::new(
                "ledger".to_owned(),
                chain_override.unwrap_or(self.chain),
                self.request.consumer,
                self.request.binding.clone(),
                self.request.policy_sequence,
                self.request.policy_digest,
                self.request.authority.clone(),
                self.minted.reservation.as_ref().map(|r| r.id()),
                self.minted.bindings_digest,
                self.recorded,
                &RecomputedFacts {
                    content_digest: crate::checked::digest::content_digest(
                        AuthorizationDomain::Transaction,
                        &digest_override.unwrap_or(self.tx_hash),
                    ),
                    entries_digest: crate::checked::digest::entries_digest(&self.request.holds),
                    audit,
                },
            )
        }
    }

    /// A success only the primary reported leaves a protected testnet receipt
    /// pending without a ledger, and finalizes a standard testnet one.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn primary_success_keeps_a_protected_testnet_receipt_pending() {
        use stellar_agent_core::profile::caip2::Caip2;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for (protected, status, ledger) in [
            (true, ReceiptStatus::Pending, None),
            (false, ReceiptStatus::Success, Some(1005)),
        ] {
            let fx = CheckedRecorderFixture::new(
                Caip2::Testnet,
                protected,
                "primary-success",
                false,
                true,
            );
            let recorder = fx.recorder(false);
            fx.consume(&recorder).unwrap();
            recorder
                .outcome(
                    &fx.intent,
                    &SubmissionOutcome::Success {
                        ledger: Some(1005),
                        created_at: None,
                    },
                )
                .await;
            let receipt = fx.receipts.get(&fx.intent.envelope_hash).unwrap().unwrap();
            assert_eq!(receipt.status, status, "protected={protected}");
            assert_eq!(receipt.ledger, ledger, "protected={protected}");
            assert!(receipt.submitted);
        }
    }

    /// A protected testnet receipt holds its source and sequence after it
    /// leaves `Pending`, until the window releases the sequence.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_protected_testnet_pair_is_held_until_its_sequence_is_released() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let fx = CheckedRecorderFixture::new(
            stellar_agent_core::profile::caip2::Caip2::Testnet,
            true,
            "protected-pair",
            false,
            true,
        );
        let recorder = fx.recorder(false);
        fx.consume(&recorder).unwrap();
        recorder
            .outcome(
                &fx.intent,
                &SubmissionOutcome::Timeout {
                    tx_hash: fx.intent.tx_hash.clone(),
                },
            )
            .await;
        fx.receipts
            .finalize(&fx.intent.envelope_hash, ReceiptStatus::Success, Some(9))
            .unwrap();

        let second = SubmissionIntent {
            envelope_hash: "7a".repeat(32),
            tx_hash: "8b".repeat(32),
            ..fx.intent.clone()
        };
        let claimant = fx.recorder(false).with_operation(None);
        let refused = claimant.claim_receipt(&second, false).unwrap_err();
        assert!(
            matches!(
                &refused,
                WalletError::Submission(SubmissionError::TxAlreadySubmitted { hash })
                    if *hash == fx.intent.tx_hash
            ),
            "{refused:?}"
        );
        assert!(fx.receipts.get(&second.envelope_hash).unwrap().is_none());

        let attempt = fx.attempt.unwrap();
        OperationRecorder::new(
            &fx.ledger.store,
            &fx.ledger.profile,
            &mut *fx.writer.lock().unwrap(),
            "protected-pair-release",
        )
        .record_evidence(
            attempt.operation_id,
            attempt.attempt_index,
            &crate::policy_state::operations::EvidenceInput {
                sequence_released: Some(crate::policy_state::operations::SequenceReleaseInput {
                    primary_ledger: 300,
                    witness_ledger: 300,
                    min_close_time_ms: 1_800_000_000_000,
                }),
                ..Default::default()
            },
        )
        .unwrap();
        claimant.claim_receipt(&second, false).unwrap();
        assert!(fx.receipts.get(&second.envelope_hash).unwrap().is_some());
    }

    /// A protected testnet claim refuses without an audit writer and, with
    /// one, stores the recorder's ledger observation in the window.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn a_protected_testnet_claim_needs_its_writer_and_stores_the_observation() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let fx = CheckedRecorderFixture::new(
            stellar_agent_core::profile::caip2::Caip2::Testnet,
            true,
            "protected-claim",
            false,
            false,
        );
        let observation = crate::policy_state::WindowObservation {
            ledger: 700,
            close_time_floor_ms: 1_800_000_000_000,
            observed_at_ms: 1_800_000_000_001,
        };
        let mut recorder = fx.recorder(false).with_observation(Some(observation));
        let writer = recorder.audit.take();
        assert_eq!(
            recorder
                .claim_receipt(&fx.intent, false)
                .unwrap_err()
                .code(),
            "submission.record_unavailable"
        );
        assert!(fx.receipts.get(&fx.intent.envelope_hash).unwrap().is_none());

        recorder.audit = writer;
        recorder.claim_receipt(&fx.intent, false).unwrap();
        assert!(fx.receipts.get(&fx.intent.envelope_hash).unwrap().is_some());
        let window: serde_json::Value =
            serde_json::from_slice(&std::fs::read(fx.ledger.store.path()).unwrap()[32..]).unwrap();
        assert_eq!(
            window["last_observation"],
            serde_json::to_value(observation).unwrap()
        );
    }

    /// Binding a prepared recorder keeps every prepared fact and attaches the
    /// authorization's minted entries, its attempt and the observation.
    #[test]
    #[serial_test::serial(keyring, clock)]
    #[serial_test::serial]
    fn binding_a_prepared_recorder_carries_every_fact() {
        use crate::checked::authorization::tests::typed_header::{
            inputs, transaction_authorization,
        };
        use crate::policy_state::{SubmissionObservation, WindowObservation};

        let mut bound = 0;
        inputs(|context, store, request, minted, audit, present| {
            if !present {
                return;
            }
            let dir = tempfile::tempdir().unwrap();
            let witness = test_witness();
            let floor = RecordingFloor(Mutex::new(None));
            let writer = Arc::clone(audit.writer());
            let legs = vec![ValueLegRecord {
                action: stellar_agent_core::audit_log::schema::ValueActionKind::Payment,
                amount: Some(78),
                asset: Some("native".to_owned()),
                destination_redacted: None,
                destination_sha256: None,
            }];
            let receipts = ReceiptStore::open_at(dir.path(), "bound-profile").unwrap();
            let receipts_path = receipts.file_path().unwrap();
            let prepared = crate::submission_flow::PreparedRecorder {
                profile: context.profile(),
                profile_name: "bound-profile".to_owned(),
                tool: "stellar_pay_commit",
                chain_id: "stellar:testnet".to_owned(),
                policy_decision: PolicyDecision::RequireApproval,
                legs: legs.clone(),
                provenance: Some(test_provenance()),
                nonce_id: Some("bound-nonce".to_owned()),
                now_ms: 71,
                receipts,
                window: store.clone(),
                audit: Arc::clone(&writer),
                request_id: "bound-request".to_owned(),
                witness: Some(&witness),
                tombstone: Some(ApprovalTombstone {
                    store_dir: dir.path().to_owned(),
                    profile_name: "bound-profile".to_owned(),
                    approval_nonce: "bound-approval".to_owned(),
                }),
                sequence_floor: Some(&floor),
                deferred_approval: true,
                sac_payment: None,
            };
            let authorization =
                transaction_authorization(context, store, request, minted, audit, present);
            let link = authorization.header.operation.unwrap();
            let operation = OperationAttempt {
                operation_id: link.operation_id,
                attempt_index: link.attempt_index,
            };
            let observation = WindowObservation {
                ledger: 74,
                close_time_floor_ms: 75,
                observed_at_ms: 76,
            };
            let recorder = prepared
                .bind_authorized(
                    &authorization,
                    SubmissionObservation {
                        pre_exposure_ledger: Some(77),
                        observation: Some(observation),
                    },
                )
                .inner;
            assert!(std::ptr::eq(recorder.profile, context.profile()));
            assert_eq!(recorder.profile_name, "bound-profile");
            assert_eq!(recorder.tool, "stellar_pay_commit");
            assert_eq!(recorder.chain_id.as_deref(), Some("stellar:testnet"));
            assert_eq!(recorder.policy_decision, PolicyDecision::RequireApproval);
            assert_eq!(recorder.legs, legs);
            assert_eq!(recorder.receipts.file_path().unwrap(), receipts_path);
            assert_eq!(recorder.window.path(), store.path());
            assert_eq!(recorder.request_id, "bound-request");
            assert_eq!(recorder.nonce_id.as_deref(), Some("bound-nonce"));
            assert_eq!(recorder.now_ms, 71);
            assert!(!recorder.window_entries.is_empty());
            assert_eq!(recorder.window_entries, authorization.entries());
            assert!(Arc::ptr_eq(recorder.audit.as_ref().unwrap(), &writer));
            assert_eq!(recorder.witness, Some(witness.record()));
            assert_eq!(
                recorder.approval.as_ref().unwrap().approval_nonce,
                "bound-approval"
            );
            assert!(std::ptr::addr_eq(recorder.sequence_floor.unwrap(), &floor));
            assert!(recorder.owed_approval.is_some());
            assert_eq!(recorder.provenance, Some(test_provenance()));
            assert_eq!(recorder.operation, Some(operation));
            assert_eq!(recorder.pre_exposure_ledger, Some(77));
            assert_eq!(recorder.observation, Some(observation));
            bound += 1;
        });
        assert_eq!(bound, 1);
    }

    #[allow(clippy::panic, reason = "checked fixture variant assertions")]
    fn checked_ledger_accounting_case(request_id: &str) {
        use crate::policy_state::ledger::AuthorizationState;
        use stellar_agent_core::audit_log::schema::EventKind;
        use stellar_agent_core::profile::caip2::Caip2;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            for entries in [false, true] {
                for (failed_mark, operation) in
                    [(false, false), (true, false), (false, true), (true, true)]
                {
                    let fx =
                        CheckedRecorderFixture::new(chain, false, request_id, entries, operation);
                    let recorder = fx.recorder(false);
                    struct Reset;
                    impl Drop for Reset {
                        fn drop(&mut self) {
                            TEST_FAIL_MARK_SUBMITTED.set(false);
                        }
                    }
                    let _reset = Reset;
                    TEST_FAIL_MARK_SUBMITTED.set(failed_mark);
                    let result = fx.consume(&recorder);
                    let refusal = "submission.record_unavailable";
                    if failed_mark {
                        assert_eq!(result.unwrap_err().report("checked-mark").code(), refusal);
                    } else {
                        result.unwrap();
                    }
                    let retained = operation || !failed_mark;
                    let (state, consumption) = fx.ledger.consumed_record(fx.minted.id);
                    assert_eq!(state, AuthorizationState::Used);
                    let ConsumptionBinding::Transaction(bound) = consumption.unwrap() else {
                        panic!("transaction binding")
                    };
                    assert_eq!(bound.envelope_hash, fx.envelope_hash);
                    assert_eq!(bound.tx_hash, fx.tx_hash);
                    assert_eq!(bound.chain_scope, Some(fx.intent.chain_scope));
                    assert_eq!(bound.sequence, fx.intent.sequence);
                    assert_eq!(bound.source, fx.intent.source);
                    assert_eq!(bound.submission_ledger, fx.intent.submission_ledger);
                    assert_eq!(bound.max_time, fx.intent.max_time);
                    assert_eq!(bound.pending_since_ms, recorder.now_ms);
                    assert_eq!(bound.destinations, (&fx.intent.destinations).into());
                    assert_eq!(bound.fee_bump, None);
                    assert_eq!(bound.submission_anchor, None);
                    let rows = stellar_agent_core::audit_log::test_helpers::verified_audit_entries(
                        &fx.writer,
                    );
                    let mut steps = Vec::new();
                    for row in &rows {
                        let step = match &row.event_kind {
                            EventKind::OperationTransition { step, .. } => step.as_str(),
                            EventKind::ValueActionPending { .. } => "pending",
                            EventKind::ValueActionFailed { code, .. } => code.as_str(),
                            _ => continue,
                        };
                        assert_eq!(row.request_id, request_id, "{step}");
                        steps.push(step);
                    }
                    let mut expected = if operation {
                        vec!["prepared", "authorized", "sending", "pending", "expose"]
                    } else {
                        vec!["pending"]
                    };
                    if failed_mark {
                        expected.push(if operation {
                            "sent_outcome_unknown"
                        } else {
                            refusal
                        });
                    }
                    assert_eq!(steps, expected);
                    if let Some(attempt) = fx.attempt {
                        let bytes = std::fs::read(fx.ledger.store.path()).unwrap();
                        let wire: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
                        let id = serde_json::to_value(attempt.operation_id).unwrap();
                        let record = wire["operations"]["records"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .find(|r| r["id"] == id)
                            .unwrap();
                        if failed_mark {
                            assert_eq!(record["state"], "sent_outcome_unknown");
                            assert_eq!(record["attempts"][0]["outcome"], "sent_outcome_unknown");
                            assert_eq!(
                                record["result"],
                                serde_json::json!({
                                    "tx_hash": fx.intent.tx_hash, "error_code": refusal,
                                })
                            );
                        } else {
                            assert_eq!(record["state"], "sending");
                            assert!(record["attempts"][0]["outcome"].is_null());
                            assert!(record["result"].is_null());
                        }
                        let exposure = &record["attempts"][0]["exposure"];
                        assert_eq!(
                            exposure["identity"],
                            serde_json::to_value(ExposureIdentity::Classic {
                                envelope_sha256: fx.envelope_hash,
                                tx_hash: fx.tx_hash,
                                sequence: fx.intent.sequence,
                                max_time: fx.intent.max_time,
                                receipt: fx.intent.envelope_hash.clone(),
                            })
                            .unwrap()
                        );
                        assert_eq!(exposure["source"], fx.intent.source);
                        assert_eq!(exposure["submission_ledger"], fx.intent.submission_ledger);
                        assert_eq!(record["attempts"][0]["pre_exposure_ledger"], 999);
                        assert_eq!(record["attempts"][0]["request_id"], request_id);
                    }
                    let receipt = fx.receipts.get(&fx.intent.envelope_hash).unwrap();
                    if retained {
                        let receipt = receipt.unwrap();
                        assert_eq!(receipt.status, ReceiptStatus::Pending);
                        assert_eq!(receipt.submitted, !failed_mark);
                        assert_eq!(receipt.tx_hash, fx.intent.tx_hash);
                        assert_eq!(receipt.envelope_hash, fx.intent.envelope_hash);
                    } else {
                        assert!(receipt.is_none());
                    }
                    let holds = fx
                        .ledger
                        .store
                        .pending_reservations(&fx.ledger.profile)
                        .unwrap();
                    if entries && retained {
                        assert_eq!(holds, [recorder.reservation(&fx.intent)]);
                    } else {
                        assert!(holds.is_empty());
                    }
                    assert!(fx.writer.try_lock().is_ok(), "completion releases writer");
                    if failed_mark && entries {
                        let retry = fx
                            .ledger
                            .store
                            .record_authorized(&fx.ledger.profile, &fx.request.holds);
                        if operation {
                            assert!(
                                matches!(retry, Err(WindowStoreError::PolicyDenied { .. })),
                                "{retry:?}"
                            );
                        } else {
                            retry.expect("without exposure the converted total debit is released");
                        }
                    }
                }
            }
        }
    }

    #[allow(clippy::panic, reason = "checked fixture assertions")]
    async fn checked_refusal_case(case: &str) {
        let request_id = "checked-refusal";
        use crate::policy_state::DomainBinding;
        use crate::policy_state::ledger::AuthorizationState;
        use stellar_agent_core::profile::caip2::Caip2;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            let mut fx = CheckedRecorderFixture::new(chain, false, request_id, true, true);
            if case == "pin" {
                fx.ledger.pin(8, [8; 32]);
            }
            if case == "binding"
                && let DomainBinding::Transaction { sequence, .. } = &mut fx.request.binding
            {
                *sequence += 1;
            }
            let chain_override = (case == "chain").then_some(if chain == Caip2::Mainnet {
                Caip2::Testnet
            } else {
                Caip2::Mainnet
            });
            let digest_override = (case == "digest").then_some([0xff; 32]);

            struct Reset;
            impl Drop for Reset {
                fn drop(&mut self) {
                    BEFORE_AUTHORIZED_CONSUME.take();
                    #[cfg(feature = "test-hooks")]
                    UNCOVERED_AUTHORIZED_TIP.store(false, std::sync::atomic::Ordering::Release);
                }
            }
            let _reset = Reset;
            let approval = if case == "exposed" {
                use stellar_agent_core::approval::{PendingApproval, PendingApprovalStore};
                let directory = fx
                    .ledger
                    .profile
                    .audit_log_path
                    .parent()
                    .unwrap()
                    .join("approvals");
                let path = directory.join("ledger.toml");
                let pending = PendingApproval::new_payment_pending(
                    "b64".into(),
                    b"scope",
                    fx.intent.source.clone(),
                    7,
                    "XLM".into(),
                    None,
                    100,
                    1,
                    "1000".into(),
                    600_000,
                )
                .unwrap();
                let nonce = pending.approval_nonce.clone();
                let now = pending.created_at_unix_ms;
                PendingApprovalStore::open(path.clone())
                    .unwrap()
                    .insert(pending, now)
                    .unwrap();
                Some((directory, path, nonce))
            } else {
                None
            };
            if case.starts_with("early-") {
                match case {
                    "early-scope" => {
                        fx.intent.chain_scope = crate::policy_state::ChainScope::for_chain(
                            if chain == Caip2::Mainnet {
                                Caip2::Testnet
                            } else {
                                Caip2::Mainnet
                            },
                        );
                    }
                    "early-anchor" => {
                        let pending = fx.recorder(true).pending_entry(&fx.intent);
                        fx.anchors.fail_next_writes(3);
                        fx.writer.lock().unwrap().write_entry(pending).unwrap();
                    }
                    "early-claim" => fx.recorder(true).claim_receipt(&fx.intent, false).unwrap(),
                    _ => unreachable!(),
                }
                let recorder = fx.recorder(true);
                let error = recorder.pre_send(&fx.intent).await.unwrap_err();
                let wire: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(fx.ledger.store.path()).unwrap()[32..])
                        .unwrap();
                assert_eq!(
                    wire["operations"]["records"][0]["state"],
                    "not_sent",
                    "{case}: {}",
                    error.code()
                );
                assert_eq!(
                    wire["operations"]["records"][0]["attempts"][0]["outcome"],
                    "not_sent"
                );
                assert_eq!(
                    wire["operations"]["records"][0]["result"]["error_code"],
                    error.code()
                );
                assert_eq!(
                    wire["authorizations"][0]["native_release"]["class"],
                    "proved_unspent"
                );
                assert_eq!(
                    wire["authorizations"][0]["native_release"]["bound"],
                    "always"
                );
                assert_eq!(
                    fx.receipts.get(&fx.intent.envelope_hash).unwrap().is_some(),
                    case == "early-claim"
                );
                if case == "early-anchor" {
                    let rows = stellar_agent_core::audit_log::test_helpers::verified_audit_entries(
                        &fx.writer,
                    );
                    assert!(
                        rows.iter().any(|r| matches!(
                            r.event_kind,
                            stellar_agent_core::audit_log::schema::EventKind::OperationTransition { ref step, .. } if step == "not_sent"
                        )),
                        "anchor refusal records the closing attempt row"
                    );
                }
                continue;
            }
            let phase = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let started = phase.clone();
            let writer_at_consume = fx.writer.clone();
            let failed_write = std::rc::Rc::new(std::cell::RefCell::new(None));
            let write_slot = failed_write.clone();
            let poison = case == "poison";
            let ledger_failure = case == "ledger";
            BEFORE_AUTHORIZED_CONSUME.set(Some(Box::new(move || {
                started.store(true, std::sync::atomic::Ordering::SeqCst);
                if poison {
                    assert!(
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            let _guard = writer_at_consume.lock().unwrap();
                            panic!("poison consumption writer after pending append");
                        }))
                        .is_err()
                    );
                }
                if ledger_failure {
                    *write_slot.borrow_mut() =
                        Some(crate::policy_state::store::fail_store_writes());
                }
            })));
            let observed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let count = observed.clone();
            let lock_phase = phase.clone();
            let lock_writer = fx.writer.clone();
            let observer =
                stellar_agent_core::policy::state_lock::lock_requests::observe(move |_| {
                    if lock_phase.load(std::sync::atomic::Ordering::SeqCst) {
                        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        assert!(
                            lock_writer.try_lock().is_err(),
                            "operation consume holds writer before window"
                        );
                    }
                });
            #[cfg(feature = "test-hooks")]
            if case == "tip" {
                UNCOVERED_AUTHORIZED_TIP.store(true, std::sync::atomic::Ordering::Release);
            }
            let expect = |audit| fx.consume_expect(chain_override, digest_override, audit);
            let recorder = if let Some((directory, _, nonce)) = &approval {
                fx.recorder(true).with_approval(Some(ApprovalTombstone {
                    store_dir: directory.clone(),
                    profile_name: "ledger".into(),
                    approval_nonce: nonce.clone(),
                }))
            } else {
                fx.recorder(true)
            };
            let result = recorder.pre_send_inner(
                &fx.intent,
                AccountingAction::Consume {
                    writer: &fx.writer,
                    authorization_id: fx.minted.id,
                    envelope_hash: fx.envelope_hash,
                    tx_hash: fx.tx_hash,
                    expect: &expect,
                },
            );
            phase.store(false, std::sync::atomic::Ordering::SeqCst);
            drop(observer);
            drop(failed_write.borrow_mut().take());
            if matches!(case, "locks" | "exposed") {
                result.unwrap();
                assert!(observed.load(std::sync::atomic::Ordering::SeqCst) > 0);
                assert!(fx.writer.try_lock().is_ok(), "consume guard released");
                assert!(
                    fx.receipts
                        .get(&fx.intent.envelope_hash)
                        .unwrap()
                        .unwrap()
                        .submitted
                );
                assert_eq!(
                    fx.ledger.consumed_record(fx.minted.id).0,
                    AuthorizationState::Used
                );
                if case == "exposed" {
                    let mut exposed_intent = fx.intent.clone();
                    exposed_intent.chain_scope =
                        crate::policy_state::ChainScope::for_chain(if chain == Caip2::Mainnet {
                            Caip2::Testnet
                        } else {
                            Caip2::Mainnet
                        });
                    recorder.mark_exposed(&exposed_intent.envelope_hash, &exposed_intent.tx_hash);
                    let error = recorder
                        .pre_send_inner(
                            &exposed_intent,
                            AccountingAction::Reserve {
                                linked: None,
                                exposed: true,
                            },
                        )
                        .unwrap_err()
                        .report("test");
                    assert_eq!(
                        error.code(),
                        reservation_refusal(WindowStoreError::ChainMismatch, &exposed_intent)
                            .code()
                    );
                    assert_eq!(
                        *recorder.owed_approval.as_ref().unwrap().lock().unwrap(),
                        Some(exposed_intent.envelope_hash.clone()),
                        "scope refusal defers approval"
                    );
                    use stellar_agent_core::approval::{ApprovalKind, PendingApprovalStore};
                    let (_, path, nonce) = approval.as_ref().unwrap();
                    assert!(
                        !matches!(
                            PendingApprovalStore::open(path.clone())
                                .unwrap()
                                .get(nonce)
                                .unwrap()
                                .kind,
                            ApprovalKind::Consumed { .. }
                        ),
                        "the deferred route leaves the approval pending"
                    );
                    recorder.complete_owed_approval();
                    assert!(
                        matches!(
                            PendingApprovalStore::open(path.clone())
                                .unwrap()
                                .get(nonce)
                                .unwrap()
                                .kind,
                            ApprovalKind::Consumed { .. }
                        ),
                        "deferred completion consumes the approval"
                    );
                    let wire: serde_json::Value = serde_json::from_slice(
                        &std::fs::read(fx.ledger.store.path()).unwrap()[32..],
                    )
                    .unwrap();
                    assert_eq!(
                        wire["operations"]["records"][0]["state"],
                        "sent_outcome_unknown"
                    );
                    assert_eq!(
                        fx.ledger
                            .store
                            .pending_reservations(&fx.ledger.profile)
                            .unwrap()
                            .len(),
                        1
                    );
                    assert!(
                        fx.receipts
                            .get(&exposed_intent.envelope_hash)
                            .unwrap()
                            .unwrap()
                            .submitted
                    );
                }
            } else {
                let refusal = result.unwrap_err();
                let expected = match case {
                    "chain" => Some(CheckedPrecondition::ChainMismatch),
                    "pin" => Some(CheckedPrecondition::PolicyPinMismatch),
                    "digest" => Some(CheckedPrecondition::ContentDigest),
                    "binding" => Some(CheckedPrecondition::BindingMismatch),
                    "tip" => Some(CheckedPrecondition::AuditNotAnchored),
                    _ => None,
                };
                if let Some(expected) = expected {
                    assert!(
                        matches!(&refusal, AuthorizedPathError::Refused(actual) if *actual == expected),
                        "the exact checked precondition refuses: {refusal:?}"
                    );
                }
                let error = refusal.report("checked-negative");
                assert_eq!(
                    error.code(),
                    if matches!(case, "chain" | "pin" | "digest" | "binding" | "tip") {
                        authorization_refused_code()
                    } else {
                        "submission.record_unavailable"
                    }
                );
                assert_eq!(
                    fx.ledger.consumed_record(fx.minted.id).0,
                    if poison || ledger_failure {
                        AuthorizationState::Open
                    } else {
                        AuthorizationState::Invalidated
                    },
                    "refusal never consumes; a successful unsent attempt end invalidates its authorization"
                );
                assert!(
                    fx.ledger
                        .store
                        .pending_reservations(&fx.ledger.profile)
                        .unwrap()
                        .is_empty(),
                    "refusal commits no reservation"
                );
                assert!(
                    fx.receipts.get(&fx.intent.envelope_hash).unwrap().is_none(),
                    "owned receipt removed"
                );
                if poison {
                    assert!(error.message().contains("audit writer mutex is poisoned"));
                    assert!(
                        matches!(
                            fx.writer.try_lock(),
                            Err(std::sync::TryLockError::Poisoned(_))
                        ),
                        "poisoned guard released"
                    );
                } else {
                    assert!(fx.writer.try_lock().is_ok(), "refusal releases writer");
                    let rows = stellar_agent_core::audit_log::test_helpers::verified_audit_entries(
                        &fx.writer,
                    );
                    assert!(
                        rows.iter().any(|r| matches!(
                            r.event_kind,
                            stellar_agent_core::audit_log::schema::EventKind::ValueActionFailed { .. }
                        )),
                        "owned pending row closes"
                    );
                }
                if poison || ledger_failure {
                    let wire: serde_json::Value = serde_json::from_slice(
                        &std::fs::read(fx.ledger.store.path()).unwrap()[32..],
                    )
                    .unwrap();
                    assert_eq!(
                        wire["operations"]["records"][0]["state"], "sending",
                        "failed best-effort cleanup leaves the attempt recoverable"
                    );
                    assert!(
                        matches!(
                            fx.ledger
                                .store
                                .record_authorized(&fx.ledger.profile, &fx.request.holds),
                            Err(WindowStoreError::PolicyDenied { .. })
                        ),
                        "the original six-stroop hold still consumes capacity"
                    );
                }
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn checked_operation_consumption_lock_order() {
        checked_refusal_case("locks").await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn checked_operation_consumption_writer_poison() {
        checked_refusal_case("poison").await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn checked_consumption_rejects_mismatched_chain() {
        checked_refusal_case("chain").await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn checked_consumption_rejects_mismatched_pin() {
        checked_refusal_case("pin").await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn checked_consumption_rejects_mismatched_digest() {
        checked_refusal_case("digest").await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn checked_consumption_rejects_mismatched_binding() {
        checked_refusal_case("binding").await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn checked_consumption_ledger_refusal_preserves_holds() {
        checked_refusal_case("ledger").await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    #[cfg(feature = "test-hooks")]
    async fn checked_consumption_uncovered_tip_closes_row() {
        checked_refusal_case("tip").await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn exposed_scope_refusal_ends_operation_unknown() {
        checked_refusal_case("exposed").await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn plain_early_refusals_end_the_attached_attempt() {
        for case in ["early-scope", "early-anchor", "early-claim"] {
            checked_refusal_case(case).await;
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn mismatched_unsent_proof_releases_neither_reservation() {
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::caip2::Caip2;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            let ledger = crate::policy_state::ledger::tests::Ledger::on_chain(chain, false);
            let receipts =
                ReceiptStore::open_at(ledger.profile.audit_log_path.parent().unwrap(), "ledger")
                    .unwrap();
            let recorder = WalletSubmissionRecorder::new(
                &ledger.profile,
                "ledger",
                "stellar_pay",
                None,
                PolicyDecision::Allow,
                vec![],
                vec![],
                receipts,
                ledger.store.clone(),
                None,
                None,
                "mismatched-proof",
                1_800_000_000_000,
            );
            let entries = vec![
                WindowEntry::new(
                    StateKey::new("ledger", 1, "total:native", 0),
                    1_800_000_000_000,
                    3,
                    WindowLimit::Total {
                        asset: "native".into(),
                        max_stroops: 10,
                    },
                )
                .with_epoch(Some([7; 32])),
            ];
            let mut first = DestinationRecorderFixture::intent(PaymentDestinations::None);
            first.chain_scope = crate::policy_state::ChainScope::for_chain(chain);
            let mut other = first.clone();
            other.envelope_hash = "c1".repeat(32);
            other.sequence += 1;
            let (_, first_proof) = ledger
                .store
                .record_pending_unsent(&ledger.profile, &entries, &recorder.reservation(&first))
                .unwrap();
            let (_, other_proof) = ledger
                .store
                .record_pending_unsent(&ledger.profile, &entries, &recorder.reservation(&other))
                .unwrap();
            let before = std::fs::read(ledger.store.path()).unwrap();
            recorder.settle_window(&first, WindowSettlement::Release, Some(other_proof));
            assert_eq!(
                std::fs::read(ledger.store.path()).unwrap(),
                before,
                "a mismatched proof changes neither obligation"
            );
            assert_eq!(
                ledger
                    .store
                    .pending_reservations(&ledger.profile)
                    .unwrap()
                    .len(),
                2
            );
            recorder.settle_window(&first, WindowSettlement::Release, Some(first_proof));
            let remaining = ledger.store.pending_reservations(&ledger.profile).unwrap();
            assert_eq!(
                remaining.len(),
                1,
                "the matching proof releases only its reservation"
            );
            assert!(
                ledger
                    .store
                    .holds_reservation(&ledger.profile, &other.envelope_hash)
                    .unwrap()
            );
        }
    }

    #[cfg(feature = "test-hooks")]
    struct PresendHooks;

    #[cfg(feature = "test-hooks")]
    impl Drop for PresendHooks {
        fn drop(&mut self) {
            FAIL_PENDING_ROW_APPEND.store(false, std::sync::atomic::Ordering::Release);
            *AFTER_RECEIPT_MARK_HOOK.lock().unwrap() = None;
        }
    }

    #[cfg(feature = "test-hooks")]
    #[tokio::test]
    #[serial_test::serial]
    async fn shared_presend_completion_observes_committed_identity_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let _hooks = PresendHooks;
        for entries in [false, true] {
            for writer in [false, true] {
                let fx = DestinationRecorderFixture::new();
                let mut recorder = fx.recorder();
                if !entries {
                    recorder.window_entries.clear();
                }
                if writer {
                    recorder.audit = Some(Arc::new(Mutex::new(
                        AuditWriter::open(fx.profile.audit_log_path.clone(), None).unwrap(),
                    )));
                }
                let intent = DestinationRecorderFixture::intent(PaymentDestinations::None);
                let calls = Arc::new(AtomicUsize::new(0));
                let observed = calls.clone();
                *AFTER_RECEIPT_MARK_HOOK.lock().unwrap() = Some(Arc::new(move |r, i| {
                    observed.fetch_add(1, Ordering::SeqCst);
                    let receipt = r.receipts.get(&i.envelope_hash).unwrap().unwrap();
                    assert!(receipt.submitted);
                    assert_eq!(receipt.tx_hash, i.tx_hash);
                    assert_eq!(receipt.source, i.source);
                    assert_eq!(receipt.sequence, i.sequence);
                    assert_eq!(
                        r.window.pending_reservations(r.profile).unwrap().len(),
                        usize::from(entries)
                    );
                    if let Some(audit) = &r.audit {
                        assert!(audit.try_lock().is_ok(), "completion releases writer");
                    }
                }));
                recorder.pre_send(&intent).await.unwrap();
                assert_eq!(calls.load(Ordering::SeqCst), 1, "one shared completion");
                assert_eq!(
                    recorder.pre_send(&intent).await.unwrap_err().code(),
                    "submission.tx_already_submitted"
                );
                assert_eq!(calls.load(Ordering::SeqCst), 1, "no duplicate completion");
            }
        }
        for linked in [false, true] {
            let fx = DestinationRecorderFixture::new();
            let mut recorder = fx.recorder();
            recorder.audit = Some(Arc::new(Mutex::new(
                AuditWriter::open(fx.profile.audit_log_path.clone(), None).unwrap(),
            )));
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let plan =
                crate::signed_intent::test_helpers::with_legs(&plan, &recorder.window_entries);
            recorder.signing_sizing = Some(
                stellar_agent_core::policy::v1::CheckedSizing::for_test(
                    stellar_agent_core::policy::v1::SizingBasis::MeasuredValue,
                    recorder.window_entries.clone(),
                )
                .unwrap(),
            );
            let exposure = if linked {
                recorder.admit_signed_intent(&plan).await.unwrap()
            } else {
                crate::IntentProof::new(None, plan)
            }
            .expose();
            let facts =
                crate::BindFacts::from_envelope(&envelope, &fx.profile.network_passphrase).unwrap();
            let mut intent = DestinationRecorderFixture::intent(PaymentDestinations::None);
            intent.envelope_hash = facts.envelope_hash;
            intent.tx_hash = facts.tx_hash;
            (intent.source, intent.sequence) = crate::submit::replay_identity(&envelope).unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let observed = calls.clone();
            *AFTER_RECEIPT_MARK_HOOK.lock().unwrap() = Some(Arc::new(move |r, i| {
                observed.fetch_add(1, Ordering::SeqCst);
                let receipt = r.receipts.get(&i.envelope_hash).unwrap().unwrap();
                assert!(receipt.submitted);
                assert_eq!(receipt.tx_hash, i.tx_hash);
                assert_eq!(receipt.source, i.source);
                assert_eq!(receipt.sequence, i.sequence);
                let reservations = r.window.pending_reservations(r.profile).unwrap();
                assert_eq!(reservations.len(), 1);
                assert_eq!(reservations[0].id, i.envelope_hash);
                assert_eq!(reservations[0].tx_hash, i.tx_hash);
                assert!(r.audit.as_ref().unwrap().try_lock().is_ok());
            }));
            let binding = crate::IntentBinding::new(&exposure, &envelope);
            recorder.pre_send_bound(&intent, &binding).await.unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1, "one bound completion");
            assert_eq!(
                recorder
                    .pre_send_bound(&intent, &binding)
                    .await
                    .unwrap_err()
                    .code(),
                "submission.tx_already_submitted"
            );
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "no duplicate bound completion"
            );
        }
    }

    #[cfg(feature = "test-hooks")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn shared_presend_lock_order_and_guard_release() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let _hooks = PresendHooks;
        let fx = DestinationRecorderFixture::new();
        let mut recorder = fx.recorder();
        let writer = Arc::new(Mutex::new(
            AuditWriter::open(fx.profile.audit_log_path.clone(), None).unwrap(),
        ));
        recorder.audit = Some(writer.clone());
        let receipts = fx.receipts.clone();
        let intent = DestinationRecorderFixture::intent(PaymentDestinations::None);
        let observed_intent = intent.clone();
        let observed_writer = writer.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let _observer = observe_pending_writer_for_test(Arc::new(move |profile, window| {
            observed.fetch_add(1, Ordering::SeqCst);
            assert!(
                observed_writer.try_lock().is_ok(),
                "append boundary releases writer"
            );
            assert!(window.pending_reservations(profile).unwrap().is_empty());
            assert!(
                receipts
                    .get(&observed_intent.envelope_hash)
                    .unwrap()
                    .is_some()
            );
        }));
        FAIL_PENDING_ROW_APPEND.store(true, Ordering::Release);
        let result = recorder.pre_send(&intent).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(result.unwrap_err().code(), "submission.record_unavailable");
        assert!(writer.try_lock().is_ok(), "refusal releases writer");
        assert!(
            fx.window
                .pending_reservations(&fx.profile)
                .unwrap()
                .is_empty()
        );
        assert!(fx.receipts.get(&intent.envelope_hash).unwrap().is_none());

        // Production receipt claiming acquires the writer before requesting the window.
        use stellar_agent_core::policy::state_lock::WindowStoreLock;
        use stellar_agent_core::profile::caip2::Caip2;
        let ledger = crate::policy_state::ledger::tests::Ledger::on_chain(Caip2::Mainnet, false);
        let receipts =
            ReceiptStore::open_at(ledger.profile.audit_log_path.parent().unwrap(), "ledger")
                .unwrap();
        let claim_writer = Arc::new(Mutex::new(
            AuditWriter::open(
                ledger.profile.audit_log_path.clone(),
                Some(
                    stellar_agent_core::audit_log::tip_anchor::KeyedAuditAccess::new(
                        zeroize::Zeroizing::new([0x5c; 32]),
                        Arc::new(
                            stellar_agent_core::audit_log::tip_anchor::InMemoryTipAnchorStore::new(
                            ),
                        ),
                    ),
                ),
            )
            .unwrap(),
        ));
        let recorder = WalletSubmissionRecorder::new(
            &ledger.profile,
            "ledger",
            "stellar_pay",
            None,
            PolicyDecision::Allow,
            vec![],
            vec![],
            receipts.clone(),
            ledger.store.clone(),
            Some(claim_writer.clone()),
            None,
            "claim-locks",
            1_800_000_000_000,
        );
        let observed = Arc::new(AtomicUsize::new(0));
        let count = observed.clone();
        let writer = claim_writer.clone();
        let receipt_check = receipts.clone();
        let envelope_hash = intent.envelope_hash.clone();
        let observer = stellar_agent_core::policy::state_lock::lock_requests::observe(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            assert!(
                writer.try_lock().is_err(),
                "claim holds writer before window"
            );
            assert!(
                receipt_check.get(&envelope_hash).unwrap().is_none(),
                "receipt is not claimed before the window"
            );
        });
        recorder.claim_receipt(&intent, false).unwrap();
        drop(observer);
        assert!(
            observed.load(Ordering::SeqCst) > 0,
            "production claim requests window"
        );
        assert!(claim_writer.try_lock().is_ok());
        assert!(
            WindowStoreLock::acquire_for(
                ledger.store.path(),
                &ledger.profile.policy_window_state_key_id,
            )
            .is_ok()
        );
        assert!(receipts.get(&intent.envelope_hash).unwrap().is_some());
    }

    #[cfg(feature = "test-hooks")]
    #[tokio::test]
    #[serial_test::serial]
    async fn shared_presend_refusal_preserves_owned_and_exposed_state() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let _hooks = PresendHooks;
        for exposed in [false, true] {
            let fx = DestinationRecorderFixture::new();
            let mut recorder = fx.recorder();
            recorder.audit = Some(Arc::new(Mutex::new(
                AuditWriter::open(fx.profile.audit_log_path.clone(), None).unwrap(),
            )));
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let exposure = crate::IntentProof::new(None, plan).expose();
            let facts =
                crate::BindFacts::from_envelope(&envelope, &fx.profile.network_passphrase).unwrap();
            let mut intent = DestinationRecorderFixture::intent(PaymentDestinations::None);
            intent.envelope_hash = facts.envelope_hash;
            intent.tx_hash = facts.tx_hash;
            (intent.source, intent.sequence) = crate::submit::replay_identity(&envelope).unwrap();
            FAIL_PENDING_ROW_APPEND.store(true, std::sync::atomic::Ordering::Release);
            let result = if exposed {
                recorder
                    .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
                    .await
            } else {
                recorder.pre_send(&intent).await
            };
            assert_eq!(result.unwrap_err().code(), "submission.record_unavailable");
            let receipt = fx.receipts.get(&intent.envelope_hash).unwrap();
            assert_eq!(receipt.is_some(), exposed);
            if let Some(receipt) = receipt {
                assert!(receipt.submitted);
            }
            assert_eq!(
                fx.window.pending_reservations(&fx.profile).unwrap().len(),
                usize::from(exposed)
            );
        }
    }

    fn refusal_intent() -> SubmissionIntent {
        SubmissionIntent {
            chain_scope: crate::policy_state::ChainScope::for_chain(
                stellar_agent_core::profile::caip2::Caip2::Testnet,
            ),
            envelope_hash: "7a".repeat(32),
            tx_hash: "8b".repeat(32),
            source: format!("{}", stellar_strkey::ed25519::PublicKey([7; 32])),
            sequence: 7,
            max_time: 0,
            submission_ledger: 123,
            submission_anchor: None,
            send_by_ms: None,
            destinations: PaymentDestinations::None,
        }
    }

    #[test]
    #[allow(clippy::panic, reason = "a failed match is a failed test")]
    fn the_reservation_keeps_its_epoch_delegation() {
        let intent = refusal_intent();
        for error in [
            WindowStoreError::TotalEpochUnavailable {
                detail: "pin unreadable".to_owned(),
            },
            WindowStoreError::TotalEpochStale,
            WindowStoreError::TotalEpochRetired,
        ] {
            let expected = WalletError::from(error.total_epoch_error().unwrap());
            let refused = reservation_refusal(error, &intent);
            assert_eq!(refused.code(), expected.code());
            assert_eq!(refused.to_string(), expected.to_string());
            if refused.code() == "policy.total_epoch_unavailable" {
                assert!(refused.to_string().contains("pin unreadable"));
            }
        }
        for (error, code) in [
            (
                WindowStoreError::ChainMismatch,
                "policy.window_chain_mismatch",
            ),
            (
                WindowStoreError::PolicyDenied {
                    reason: Box::new(stellar_agent_core::policy::DenyReason::AssetNotAllowlisted),
                },
                "policy.deny.asset_not_allowlisted",
            ),
            (
                WindowStoreError::DuplicateReservation,
                "submission.tx_already_submitted",
            ),
            (
                WindowStoreError::WriterLocked,
                "submission.record_unavailable",
            ),
        ] {
            assert_eq!(reservation_refusal(error, &intent).code(), code);
        }
        let WalletError::Submission(SubmissionError::RecordUnavailable { detail }) =
            reservation_refusal(WindowStoreError::WriterLocked, &intent)
        else {
            panic!("expected RecordUnavailable");
        };
        assert_eq!(
            detail,
            "the spending-window reservation could not be written: policy window-state store writer is locked by another process"
        );
    }

    #[test]
    fn the_consumption_reports_the_audit_and_state_refusals() {
        let intent = refusal_intent();
        for (error, code) in [
            (
                WindowStoreError::AuditAppendFailed {
                    detail: "append refused".to_owned(),
                },
                "audit.append_failed",
            ),
            (
                WindowStoreError::UnexpectedState {
                    detail: "exposure refused".to_owned(),
                },
                "internal.unexpected_state",
            ),
            (
                WindowStoreError::BusinessIdConflict,
                "submission.record_unavailable",
            ),
            (
                WindowStoreError::WriterLocked,
                "submission.record_unavailable",
            ),
        ] {
            let operation_text = error.operation_error().map(|error| error.to_string());
            let refusal = consumption_refusal(error, &intent);
            assert_eq!(refusal.code(), code);
            assert!(matches!(refusal, ConsumptionRefusal::Error(_)));
            if matches!(code, "audit.append_failed" | "internal.unexpected_state") {
                assert!(
                    matches!(refusal, ConsumptionRefusal::Error(error) if Some(error.to_string()) == operation_text)
                );
            }
        }
        assert!(matches!(
            consumption_refusal(
                WindowStoreError::AuthorizationRefused {
                    precondition: CheckedPrecondition::NotOpen,
                },
                &intent
            ),
            ConsumptionRefusal::Precondition(CheckedPrecondition::NotOpen)
        ));
    }

    #[test]
    fn consumption_keeps_duplicate_and_accounting_outcomes() {
        let intent = refusal_intent();
        let duplicate = consumption_refusal(WindowStoreError::DuplicateConsumption, &intent);
        assert_eq!(duplicate.code(), "submission.tx_already_submitted");
        assert!(
            matches!(duplicate, ConsumptionRefusal::Error(error) if error.to_string() == already_submitted(&intent).to_string())
        );
        for error in [
            WindowStoreError::AccountingOverflow,
            WindowStoreError::AccountingInvalid,
        ] {
            let refusal = consumption_refusal(error, &intent);
            assert_eq!(refusal.code(), "submission.record_unavailable");
        }
    }

    /// Collecting the consumed inbox row before the receipt acknowledges it
    /// leaves the repair successful and idempotent: no inbox row reappears,
    /// and the receipt keeps holding the spent nonce.
    #[test]
    #[serial_test::serial]
    fn repair_after_gc_acknowledges_without_recreating_the_entry() {
        use stellar_agent_core::approval::{
            ApprovalKind, ConsumedOutcome, PendingApproval, PendingApprovalStore,
            RuleApprovalSpentStore, SpentSet, approval_nonce_spent_marker,
        };
        use stellar_agent_core::profile::receipt::{
            AttemptRef, BeginSubmissionOutcome, SequenceReleases,
        };
        use stellar_agent_core::profile::schema::KeyringEntryRef;
        use stellar_agent_headless_keyring::crypto::ProtectionMode;
        use stellar_agent_headless_keyring::store::HeadlessStore;
        use zeroize::Zeroizing;

        struct RestoreKeyringStore(Option<std::sync::Arc<keyring_core::CredentialStore>>);
        impl RestoreKeyringStore {
            fn new() -> Self {
                Self(keyring_core::unset_default_store())
            }
        }
        impl Drop for RestoreKeyringStore {
            fn drop(&mut self) {
                keyring_core::unset_default_store();
                if let Some(store) = self.0.take() {
                    keyring_core::set_default_store(store);
                }
            }
        }

        struct PriorCarriesApproval([u8; 32]);
        impl SequenceReleases for PriorCarriesApproval {
            fn sequence_released(&self, _attempt: &AttemptRef) -> bool {
                false
            }
            fn carries_approval(&self, holder: &AttemptRef) -> bool {
                *holder == AttemptRef::EnvelopeHash(self.0)
            }
        }

        // 1. Receipt-store precondition (`store.rs:6703`): a sibling submitted
        //    receipt for the same nonce already acknowledged consumption, so
        //    collection succeeds from the receipt store without any callback
        //    while `"envelope"` still owes acknowledgement.
        let dir = tempfile::tempdir().unwrap();
        let receipts = ReceiptStore::open_at(&dir.path().join("receipts"), "repair").unwrap();
        let approvals = dir.path().join("approvals");
        let entry = PendingApproval::new_payment_pending(
            "b64xdr".to_owned(),
            b"repair-envelope",
            stellar_strkey::ed25519::PublicKey([0x21; 32])
                .to_string()
                .to_string(),
            1_000_000,
            "XLM".to_owned(),
            None,
            100,
            7,
            "1000".to_owned(),
            600_000,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        let tx_hash = "a".repeat(64);
        let prior_bytes = [0x11; 32];
        let prior_envelope = stellar_agent_core::hex::encode(&prior_bytes);
        assert!(matches!(
            receipts
                .begin_submission_with_approval(
                    stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                    &prior_envelope,
                    &"c".repeat(64),
                    "source",
                    0,
                    0,
                    99,
                    Some(&nonce)
                )
                .unwrap(),
            BeginSubmissionOutcome::Recorded
        ));
        receipts.mark_submitted(&prior_envelope).unwrap();
        assert!(matches!(
            receipts
                .begin_submission_releasing(
                    stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                    "envelope",
                    &tx_hash,
                    "source",
                    1,
                    0,
                    100,
                    Some(&nonce),
                    &PriorCarriesApproval(prior_bytes),
                )
                .unwrap(),
            BeginSubmissionOutcome::Recorded
        ));
        receipts.mark_submitted("envelope").unwrap();
        {
            let mut inbox = PendingApprovalStore::open(approvals.join("repair.toml")).unwrap();
            let now = entry.created_at_unix_ms;
            inbox.insert(entry, now).unwrap();
            assert!(
                inbox
                    .consume(&nonce, &tx_hash, ConsumedOutcome::Unknown)
                    .unwrap()
            );
            assert_eq!(inbox.gc_expired_and_consumed(now).unwrap(), 0);
            assert!(matches!(
                inbox.get(&nonce).unwrap().kind,
                ApprovalKind::Consumed { .. }
            ));
            receipts.mark_approval_consumed(&prior_envelope).unwrap();
            assert!(!receipts.get("envelope").unwrap().unwrap().approval_consumed);
            assert_eq!(inbox.gc_expired_and_consumed(now).unwrap(), 1);
        }
        for attempt in 0..2 {
            repair_approval_consumption(&receipts, "envelope", &approvals, "repair", None).unwrap();
            let inbox = PendingApprovalStore::open(approvals.join("repair.toml")).unwrap();
            assert!(
                inbox.get(&nonce).is_none(),
                "attempt {attempt}: no entry reappears"
            );
            assert_eq!(inbox.len(), 0, "attempt {attempt}");
            let receipt = receipts.get("envelope").unwrap().unwrap();
            assert!(receipt.approval_consumed, "attempt {attempt}");
            assert_eq!(receipt.approval_nonce.as_deref(), Some(nonce.as_str()));
        }
        assert!(receipts.find_by_approval_nonce(&nonce).unwrap().is_some());
        assert!(matches!(
            receipts
                .begin_submission_with_approval(
                    stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                    "again",
                    &"b".repeat(64),
                    "source",
                    2,
                    0,
                    100,
                    Some(&nonce)
                )
                .unwrap(),
            BeginSubmissionOutcome::DuplicateApproval(_)
        ));

        // 2. Protected spent-record evidence: a lone unacknowledged receipt
        //    cannot authorize collection on its own, and collection succeeds
        //    only once the production `KeyringRuleApprovalSpentStore` writer
        //    persists the profile/chain/nonce marker into the protected
        //    on-disk keyring store; the collection callback reads that
        //    persisted store, and repair still acknowledges `"envelope"`
        //    idempotently.
        let dir = tempfile::tempdir().unwrap();
        let _restore_keyring = RestoreKeyringStore::new();
        let keyring_path = dir.path().join("spent.keyring");
        keyring_core::set_default_store(std::sync::Arc::new(HeadlessStore::new(
            keyring_path.clone(),
            ProtectionMode::EnvKey(std::sync::Arc::new(Zeroizing::new([0x42; 32]))),
        )));
        let attestation_key =
            KeyringEntryRef::new("stellar-agent-attestation-repair-test", "repair");
        let spent_store = crate::keyring::KeyringRuleApprovalSpentStore::new(&attestation_key);
        let receipts = ReceiptStore::open_at(&dir.path().join("receipts"), "repair").unwrap();
        let approvals = dir.path().join("approvals");
        let entry = PendingApproval::new_payment_pending(
            "b64xdr".to_owned(),
            b"repair-envelope",
            stellar_strkey::ed25519::PublicKey([0x21; 32])
                .to_string()
                .to_string(),
            1_000_000,
            "XLM".to_owned(),
            None,
            100,
            7,
            "1000".to_owned(),
            600_000,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        let expiry = entry.expires_at_unix_ms;
        assert!(matches!(
            receipts
                .begin_submission_with_approval(
                    stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                    "envelope",
                    &tx_hash,
                    "source",
                    1,
                    0,
                    100,
                    Some(&nonce)
                )
                .unwrap(),
            BeginSubmissionOutcome::Recorded
        ));
        receipts.mark_submitted("envelope").unwrap();
        {
            let mut inbox = PendingApprovalStore::open(approvals.join("repair.toml")).unwrap();
            let now = entry.created_at_unix_ms;
            inbox.insert(entry, now).unwrap();
            assert!(
                inbox
                    .consume(&nonce, &tx_hash, ConsumedOutcome::Unknown)
                    .unwrap()
            );
            let read_persisted_evidence = |entry: &PendingApproval| {
                let raw = crate::keyring::KeyringRuleApprovalSpentStore::new(&attestation_key)
                    .load()
                    .unwrap();
                let persisted = SpentSet::parse(raw.as_deref()).unwrap();
                persisted.contains(&approval_nonce_spent_marker(
                    "repair",
                    "stellar:testnet",
                    &entry.approval_nonce,
                ))
            };
            inbox.allow_collection_with(read_persisted_evidence);
            assert_eq!(inbox.gc_expired_and_consumed(now).unwrap(), 0);
            assert!(matches!(
                inbox.get(&nonce).unwrap().kind,
                ApprovalKind::Consumed { .. }
            ));
            let mut spent = SpentSet::parse(spent_store.load().unwrap().as_deref()).unwrap();
            spent
                .insert(
                    approval_nonce_spent_marker("repair", "stellar:testnet", &nonce),
                    expiry,
                    now,
                )
                .unwrap();
            spent_store.store(&spent.encode()).unwrap();
            inbox.allow_collection_with(read_persisted_evidence);
            assert_eq!(inbox.gc_expired_and_consumed(now).unwrap(), 1);
            assert!(
                keyring_path.is_file(),
                "protected keyring store must persist the spent record on disk"
            );
        }
        for attempt in 0..2 {
            repair_approval_consumption(&receipts, "envelope", &approvals, "repair", None).unwrap();
            let inbox = PendingApprovalStore::open(approvals.join("repair.toml")).unwrap();
            assert!(
                inbox.get(&nonce).is_none(),
                "attempt {attempt}: no entry reappears"
            );
            assert_eq!(inbox.len(), 0, "attempt {attempt}");
            let receipt = receipts.get("envelope").unwrap().unwrap();
            assert!(receipt.approval_consumed, "attempt {attempt}");
            assert_eq!(receipt.approval_nonce.as_deref(), Some(nonce.as_str()));
        }
        assert!(receipts.find_by_approval_nonce(&nonce).unwrap().is_some());
        assert!(matches!(
            receipts
                .begin_submission_with_approval(
                    stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                    "again",
                    &"b".repeat(64),
                    "source",
                    2,
                    0,
                    100,
                    Some(&nonce)
                )
                .unwrap(),
            BeginSubmissionOutcome::DuplicateApproval(_)
        ));
    }

    /// The repair of a sent payment completes whatever the stored summary
    /// destination holds: a checksum-bad stored destination is consumed, and
    /// the receipt acknowledges the consumption obligation.
    #[test]
    fn consumption_repair_completes_for_a_refused_stored_destination() {
        use stellar_agent_core::approval::{ApprovalKind, PendingApproval, PendingApprovalStore};
        use stellar_agent_core::profile::receipt::BeginSubmissionOutcome;
        let dir = tempfile::tempdir().unwrap();
        let receipts = ReceiptStore::open_at(dir.path(), "repair").unwrap();
        let approvals = dir.path().join("approvals");
        let path = approvals.join("repair.toml");
        let good = stellar_strkey::ed25519::PublicKey([0x21; 32])
            .to_string()
            .to_string();
        let entry = PendingApproval::new_payment_pending(
            "b64xdr".to_owned(),
            b"repair-envelope",
            good.clone(),
            1_000_000,
            "XLM".to_owned(),
            None,
            100,
            7,
            "1000".to_owned(),
            600_000,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        let tx_hash = "a".repeat(64);
        assert!(matches!(
            receipts
                .begin_submission_with_approval(
                    stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                    "envelope",
                    &tx_hash,
                    "source",
                    1,
                    0,
                    100,
                    Some(&nonce)
                )
                .unwrap(),
            BeginSubmissionOutcome::Recorded
        ));
        receipts.mark_submitted("envelope").unwrap();
        {
            let mut inbox = PendingApprovalStore::open(path.clone()).unwrap();
            let now = entry.created_at_unix_ms;
            inbox.insert(entry, now).unwrap();
        }
        let bad = format!("{}A", &good[..55]);
        assert_ne!(bad, good);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace(&good, &bad)).unwrap();
        let inbox = PendingApprovalStore::open(path.clone()).unwrap();
        assert!(
            stellar_agent_core::approval::verify_stored_destination(
                &inbox.get(&nonce).unwrap().kind
            )
            .is_err()
        );
        drop(inbox);

        repair_approval_consumption(&receipts, "envelope", &approvals, "repair", None).unwrap();
        let receipt = receipts.get("envelope").unwrap().unwrap();
        assert!(receipt.approval_consumed);
        let inbox = PendingApprovalStore::open(path).unwrap();
        let kind = &inbox.get(&nonce).unwrap().kind;
        assert!(
            matches!(kind, ApprovalKind::Consumed { tx_hash: consumed, .. } if consumed == &tx_hash),
            "{kind:?}"
        );
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn bound_mismatch_refuses_at_gate_and_bind() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::signed_intent::test_helpers::intent_fixture_kind;
        use stellar_agent_core::policy::v1::{CheckedSizing, SizingBasis};
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_xdr::{LedgerBounds, Preconditions, PreconditionsV2, TransactionEnvelope};
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet_named(
            "intent",
            "bound-recorder",
            "account",
            "bound-recorder-nonce",
            "account",
        )
        .build();
        let window = PersistedWindowStore::at_path(dir.path().join("intent.window"));
        let (fixture, mut envelope) = intent_fixture_kind(2);
        let plan = fixture.with_envelope_max_ledger(50).unwrap();
        let set_bound = |envelope: &mut TransactionEnvelope, maximum: Option<u32>| {
            let TransactionEnvelope::Tx(tx) = envelope else {
                unreachable!()
            };
            tx.tx.cond = Preconditions::V2(PreconditionsV2 {
                time_bounds: None,
                ledger_bounds: maximum.map(|max_ledger| LedgerBounds {
                    min_ledger: 0,
                    max_ledger,
                }),
                min_seq_num: None,
                min_seq_age: stellar_xdr::Duration(0),
                min_seq_ledger_gap: 0,
                extra_signers: Default::default(),
            });
        };
        set_bound(&mut envelope, Some(50));
        let recorder = WalletSubmissionRecorder::new(
            &profile,
            "intent",
            "test",
            Some("stellar:testnet".into()),
            PolicyDecision::Allow,
            vec![],
            plan.legs().to_vec(),
            ReceiptStore::open_at(dir.path(), "intent").unwrap(),
            window.clone(),
            None,
            None,
            "fixture",
            1000,
        )
        .with_signing_sizing(
            CheckedSizing::for_test(SizingBasis::MeasuredValue, plan.legs().to_vec()).unwrap(),
        );
        let _clock = crate::clock::set_now_ms_for_test(1000);
        let exposure = recorder.admit_signed_intent(&plan).await.unwrap().expose();
        let before = std::fs::read(window.path()).unwrap();
        let before_views =
            serde_json::to_value(window.signed_intents("intent", &profile).unwrap()).unwrap();
        for maximum in [None, Some(0), Some(49), Some(51)] {
            let mut changed = envelope.clone();
            set_bound(&mut changed, maximum);
            let facts =
                crate::BindFacts::from_envelope(&changed, Caip2::Testnet.network_passphrase())
                    .unwrap_or_else(|_| {
                        crate::BindFacts::from_envelope(
                            &envelope,
                            Caip2::Testnet.network_passphrase(),
                        )
                        .unwrap()
                    });
            let (source, sequence) = crate::submit::replay_identity(&changed).unwrap();
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
                envelope_hash: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source,
                sequence,
                max_time: 0,
                submission_ledger: 1,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };
            let binding = crate::IntentBinding::new(&exposure, &changed);
            let error = recorder
                .pre_send_bound(&intent, &binding)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    WalletError::Submission(SubmissionError::IntentBindingMismatch {
                        field: "expiration"
                    })
                ),
                "{maximum:?}: {error:?}"
            );
            assert_eq!(std::fs::read(window.path()).unwrap(), before);
            assert_eq!(
                serde_json::to_value(window.signed_intents("intent", &profile).unwrap()).unwrap(),
                before_views
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn entryless_admission_commits_progress() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::policy_state::ChainScope;
        use crate::signing::ledger_witness::LedgerWitnessCapability;
        use stellar_agent_core::policy::v1::{CheckedSizing, SizingBasis};
        use stellar_agent_core::profile::caip2::Caip2;
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let profile =
            Profile::builder_testnet_named("intent", "entryless", "account", "nonce", "account")
                .build();
        std::fs::write(dir.path().join("intent.toml"), "version = 2\nchain_id = \"stellar:testnet\"\nrpc_url = \"https://primary.example/rpc\"\nsecondary_rpc_url = \"https://secondary.example/rpc\"\n").unwrap();
        let window = PersistedWindowStore::at_path(dir.path().join("intent.window"))
            .with_profile_directory("intent", dir.path().to_owned());
        let receipts = ReceiptStore::open_at(dir.path(), "intent").unwrap();
        let recorder = WalletSubmissionRecorder::new(
            &profile,
            "intent",
            "fixture",
            Some("stellar:testnet".into()),
            PolicyDecision::Allow,
            vec![],
            vec![],
            receipts,
            window.clone(),
            None,
            None,
            "fixture",
            1000,
        )
        .with_signing_sizing(
            CheckedSizing::for_test(SizingBasis::NoApplicableLimit, vec![]).unwrap(),
        );
        let (mut plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
        let stellar_xdr::TransactionEnvelope::Tx(tx) = &envelope else {
            unreachable!()
        };
        let stellar_xdr::OperationBody::InvokeHostFunction(op) = &tx.tx.operations[0].body else {
            unreachable!()
        };
        plan = plan
            .classify_purpose(&op.host_function, None)
            .unwrap()
            .with_envelope_max_ledger(100)
            .unwrap();
        let clock = crate::clock::set_now_ms_for_test(1000);
        let _proof = recorder.admit_signed_intent(&plan).await.unwrap();
        assert!(!window.path().exists());
        let _exposure = window
            .admit_signed_intent(&profile, &plan)
            .unwrap()
            .expose();
        clock.set(2000);
        let instant = tokio::time::Instant::now();
        let witness = LedgerWitnessCapability::for_test(
            ChainScope::for_chain(Caip2::Testnet),
            [
                "https://primary.example/rpc",
                "https://secondary.example/rpc",
            ],
            [101, 102],
            [instant, instant],
            [1999, 2000],
            instant + std::time::Duration::from_secs(10),
        )
        .unwrap();
        let candidate = crate::signed_intent::test_helpers::intent_fixture_plan(2, 1)
            .0
            .with_capability(witness);
        let _proof = recorder.admit_signed_intent(&candidate).await.unwrap();
        let views = window.signed_intents("intent", &profile).unwrap();
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].expiry_observed_at_ms, Some(2000));
        assert_eq!(views[0].accounting_horizon, "62000");
        clock.set(2000 + crate::policy_state::store::RETENTION_MS);
        let _proof = recorder.admit_signed_intent(&candidate).await.unwrap();
        assert_eq!(window.signed_intents("intent", &profile).unwrap().len(), 1);
        clock.set(2001 + crate::policy_state::store::RETENTION_MS);
        let _proof = recorder.admit_signed_intent(&candidate).await.unwrap();
        assert!(
            window
                .signed_intents("intent", &profile)
                .unwrap()
                .is_empty()
        );
        std::fs::remove_file(window.path()).unwrap();
        let error = recorder
            .admit_signed_intent(&candidate)
            .await
            .err()
            .unwrap();
        assert!(matches!(
            error,
            WalletError::Submission(
                stellar_agent_core::SubmissionError::IntentRecordUnavailable {
                    class: "window_unavailable"
                }
            )
        ));
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn final_submission_links_and_charges_once() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::signed_intent::test_helpers::intent_fixture_plan;
        use stellar_agent_core::policy::v1::criteria::{
            WindowLimit,
            state_store::{PolicyStateStore, StateKey, WindowEntry},
        };
        use stellar_agent_core::policy::v1::{CheckedSizing, SizingBasis};
        use stellar_agent_core::profile::caip2::Caip2;
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet_named(
            "intent",
            "bind-once",
            "account",
            "bind-once-nonce",
            "account",
        )
        .build();
        let window = PersistedWindowStore::at_path(dir.path().join("intent.window"));
        let receipts = ReceiptStore::open_at(dir.path(), "intent").unwrap();
        let (plan, envelope) = intent_fixture_plan(1, 60);
        let sizing =
            CheckedSizing::for_test(SizingBasis::MeasuredValue, plan.legs().to_vec()).unwrap();
        let mut recorder = WalletSubmissionRecorder::new(
            &profile,
            "intent",
            "test",
            Some("stellar:testnet".into()),
            PolicyDecision::Allow,
            vec![],
            plan.legs().to_vec(),
            receipts,
            window.clone(),
            None,
            None,
            "request",
            1000,
        )
        .with_signing_sizing(sizing);
        let exposure = recorder.admit_signed_intent(&plan).await.unwrap().expose();
        let make_intent = |envelope: &stellar_xdr::TransactionEnvelope| {
            let facts =
                crate::BindFacts::from_envelope(envelope, Caip2::Testnet.network_passphrase())
                    .unwrap();
            let (source, sequence) = crate::submit::replay_identity(envelope).unwrap();
            SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
                envelope_hash: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source,
                sequence,
                max_time: 0,
                submission_ledger: 1,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            }
        };
        let intent = make_intent(&envelope);
        let binding = crate::IntentBinding::new(&exposure, &envelope);
        recorder.pre_send_bound(&intent, &binding).await.unwrap();
        assert_eq!(
            recorder
                .pre_send_bound(&intent, &binding)
                .await
                .unwrap_err()
                .code(),
            "submission.tx_already_submitted"
        );
        let assert_totals = |window: &PersistedWindowStore, profile: &Profile, amount, calls| {
            let state = PolicyStateStore::new();
            PersistedWindowStore::at_path(window.path().to_path_buf())
                .load_into("intent", profile, &state)
                .unwrap();
            for duration in [60, 120] {
                assert_eq!(
                    state
                        .query_window(
                            &StateKey::new("intent", 1, "native", duration),
                            stellar_agent_core::timefmt::now_unix_ms().unwrap()
                        )
                        .unwrap(),
                    (amount, calls)
                );
                assert_eq!(
                    state
                        .query_window(
                            &StateKey::new("intent", 1, "rate_limit", duration),
                            stellar_agent_core::timefmt::now_unix_ms().unwrap()
                        )
                        .unwrap(),
                    (i128::from(calls), calls)
                );
            }
        };
        assert_totals(&window, &profile, 60, 1);
        let dir_c = tempfile::tempdir().unwrap();
        let profile_c = Profile::builder_testnet_named(
            "intent-confirm",
            "bind-once",
            "account",
            "confirm-nonce",
            "account",
        )
        .build();
        let window_c = PersistedWindowStore::at_path(dir_c.path().join("intent.window"));
        let (plan_c, envelope_c) = intent_fixture_plan(3, 60);
        let sizing_c =
            CheckedSizing::for_test(SizingBasis::MeasuredValue, plan_c.legs().to_vec()).unwrap();
        let recorder_c = WalletSubmissionRecorder::new(
            &profile_c,
            "intent",
            "test",
            Some("stellar:testnet".into()),
            PolicyDecision::Allow,
            vec![],
            plan_c.legs().to_vec(),
            ReceiptStore::open_at(dir_c.path(), "intent").unwrap(),
            window_c.clone(),
            None,
            None,
            "request",
            1000,
        )
        .with_signing_sizing(sizing_c);
        let exposure_c = recorder_c
            .admit_signed_intent(&plan_c)
            .await
            .unwrap()
            .expose();
        let intent_c = make_intent(&envelope_c);
        recorder_c
            .pre_send_bound(
                &intent_c,
                &crate::IntentBinding::new(&exposure_c, &envelope_c),
            )
            .await
            .unwrap();
        recorder_c
            .outcome(
                &intent_c,
                &SubmissionOutcome::Success {
                    ledger: Some(2),
                    created_at: None,
                },
            )
            .await;
        assert_totals(&window_c, &profile_c, 60, 1);
        let intents_c = window_c.signed_intents("intent", &profile_c).unwrap();
        assert_eq!(intents_c.len(), 1);
        assert_eq!(
            intents_c[0].status,
            "authorization exposed, submission bound"
        );
        let wire_c: serde_json::Value =
            serde_json::from_slice(&std::fs::read(window_c.path()).unwrap()[32..]).unwrap();
        assert_eq!(
            wire_c["entries"].as_array().unwrap().len(),
            plan_c.legs().len()
        );
        for entry in wire_c["entries"].as_array().unwrap() {
            let records = entry["records"].as_array().unwrap();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0]["status"], "exposure");
            assert!(records[0]["observed_at_ms"].is_u64());
            assert_eq!(records[0]["signed_intent"], exposure_c.intent_id().unwrap());
        }
        recorder.settle_window(&intent, WindowSettlement::Release, None);
        assert!(window.pending_reservations(&profile).unwrap().is_empty());
        assert_eq!(
            window.signed_intents("intent", &profile).unwrap()[0].status,
            "authorization exposed, submission bound"
        );
        assert_totals(&window, &profile, 60, 1);
        recorder
            .outcome(
                &intent,
                &SubmissionOutcome::Success {
                    ledger: Some(2),
                    created_at: None,
                },
            )
            .await;
        assert_totals(&window, &profile, 60, 1);
        let (plan_b, envelope_b) = intent_fixture_plan(2, 60);
        let legs: Vec<_> = plan_b
            .legs()
            .iter()
            .map(|entry| {
                let limit = match entry.limit() {
                    WindowLimit::Amount { asset, window, .. } => WindowLimit::Amount {
                        asset: asset.clone(),
                        window: window.clone(),
                        max_stroops: 120,
                    },
                    WindowLimit::Count { window, .. } => WindowLimit::Count {
                        window: window.clone(),
                        max_calls: 2,
                    },
                    other => other.clone(),
                };
                WindowEntry::new(
                    entry.key().clone(),
                    entry.timestamp_ms(),
                    entry.amount(),
                    limit,
                )
            })
            .collect();
        recorder.window_entries = legs.clone();
        recorder.signing_sizing =
            Some(CheckedSizing::for_test(SizingBasis::MeasuredValue, legs).unwrap());
        let exposure_b = recorder
            .admit_signed_intent(&plan_b)
            .await
            .unwrap()
            .expose();
        recorder.window_entries.pop();
        let error = recorder
            .pre_send_bound(
                &make_intent(&envelope_b),
                &crate::IntentBinding::new(&exposure_b, &envelope_b),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            WalletError::Submission(SubmissionError::IntentBindingMismatch { field: "legs" })
        ));
        assert_totals(&window, &profile, 120, 2);
        assert!(
            window
                .signed_intents("intent", &profile)
                .unwrap()
                .iter()
                .any(|i| i.intent_id == exposure_b.intent_id().unwrap()
                    && i.status == "authorization exposed, submission unknown")
        );
        assert!(window.pending_reservations(&profile).unwrap().is_empty());
        assert_recorder_links_prune_to_zero().await;
    }

    async fn assert_recorder_links_prune_to_zero() {
        use crate::policy_state::ChainScope;
        use crate::signing::ledger_witness::LedgerWitnessCapability;
        use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, StateKey};
        use stellar_agent_core::policy::v1::{CheckedSizing, SizingBasis};
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_xdr::{LedgerBounds, Preconditions, PreconditionsV2, TransactionEnvelope};
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet_named(
            "intent",
            "pruned-link",
            "account",
            "pruned-link-nonce",
            "account",
        )
        .build();
        std::fs::write(dir.path().join("intent.toml"), "version = 2\nchain_id = \"stellar:testnet\"\nrpc_url = \"https://primary.example/rpc\"\nsecondary_rpc_url = \"https://secondary.example/rpc\"\n").unwrap();
        let window = PersistedWindowStore::at_path(dir.path().join("intent.window"))
            .with_profile_directory("intent", dir.path().to_owned());
        let receipts = ReceiptStore::open_at(dir.path(), "intent").unwrap();
        let (fixture, mut envelope) = crate::signed_intent::test_helpers::intent_fixture_kind(2);
        let TransactionEnvelope::Tx(tx) = &mut envelope else {
            unreachable!()
        };
        tx.tx.cond = Preconditions::V2(PreconditionsV2 {
            time_bounds: None,
            ledger_bounds: Some(LedgerBounds {
                min_ledger: 0,
                max_ledger: 50,
            }),
            min_seq_num: None,
            min_seq_age: stellar_xdr::Duration(0),
            min_seq_ledger_gap: 0,
            extra_signers: Default::default(),
        });
        let stellar_xdr::OperationBody::InvokeHostFunction(op) = &tx.tx.operations[0].body else {
            unreachable!()
        };
        let plan = fixture
            .with_envelope_max_ledger(50)
            .unwrap()
            .classify_purpose(&op.host_function, None)
            .unwrap();
        assert_eq!(
            plan.purpose(),
            Some(&crate::signed_intent::IntentPurpose::Invoke)
        );
        assert_eq!(plan.check_envelope(&envelope), Ok(()));
        let recorder = WalletSubmissionRecorder::new(
            &profile,
            "intent",
            "test",
            Some("stellar:testnet".into()),
            PolicyDecision::Allow,
            vec![],
            plan.legs().to_vec(),
            receipts.clone(),
            window.clone(),
            None,
            None,
            "pruned-link",
            1000,
        )
        .with_signing_sizing(
            CheckedSizing::for_test(SizingBasis::MeasuredValue, plan.legs().to_vec()).unwrap(),
        );
        let clock = crate::clock::set_now_ms_for_test(1000);
        let exposure = recorder.admit_signed_intent(&plan).await.unwrap().expose();
        let facts = crate::BindFacts::from_envelope(&envelope, Caip2::Testnet.network_passphrase())
            .unwrap();
        let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
        let intent = SubmissionIntent {
            chain_scope: ChainScope::for_chain(Caip2::Testnet),
            envelope_hash: facts.envelope_hash,
            tx_hash: facts.tx_hash,
            source,
            sequence,
            max_time: 0,
            submission_ledger: 1,
            submission_anchor: None,
            send_by_ms: None,
            destinations: PaymentDestinations::None,
        };
        recorder
            .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
            .await
            .unwrap();
        let standing = window.pending_reservations(&profile).unwrap();
        assert_eq!(standing.len(), 1);
        assert_eq!(standing[0].id, intent.envelope_hash);
        clock.set(2000);
        let instant = tokio::time::Instant::now();
        let witness = LedgerWitnessCapability::for_test(
            ChainScope::for_chain(Caip2::Testnet),
            [
                "https://primary.example/rpc",
                "https://secondary.example/rpc",
            ],
            [101, 102],
            [instant, instant],
            [1999, 2000],
            instant + std::time::Duration::from_secs(10),
        )
        .unwrap();
        window.observe_signed_intents(&profile, &witness).unwrap();
        assert_eq!(
            window.signed_intents("intent", &profile).unwrap()[0].expiry_observed_at_ms,
            Some(2000)
        );
        clock.set(2001 + crate::policy_state::store::RETENTION_MS);
        window.observe_signed_intents(&profile, &witness).unwrap();
        let reopened = PersistedWindowStore::at_path(window.path().to_owned());
        assert!(
            reopened
                .signed_intents("intent", &profile)
                .unwrap()
                .is_empty()
        );
        let state = PolicyStateStore::new();
        reopened.load_into("intent", &profile, &state).unwrap();
        for bucket in ["native", "rate_limit"] {
            for seconds in [
                60,
                stellar_agent_core::policy::v1::criteria::per_period_cap::MAX_SUPPORTED_WINDOW_SECS,
            ] {
                assert_eq!(
                    state
                        .query_window(
                            &StateKey::new("intent", 1, bucket, seconds),
                            2001 + crate::policy_state::store::RETENTION_MS
                        )
                        .unwrap(),
                    (0, 0)
                );
            }
        }
        assert_eq!(reopened.pending_reservations(&profile).unwrap(), standing);
        assert_eq!(
            receipts.get(&intent.envelope_hash).unwrap().unwrap().status,
            ReceiptStatus::Pending
        );
        let wire: serde_json::Value =
            serde_json::from_slice(&std::fs::read(window.path()).unwrap()[32..]).unwrap();
        assert_eq!(wire["entries"].as_array().unwrap().len(), plan.legs().len());
        for entry in wire["entries"].as_array().unwrap() {
            let records = entry["records"].as_array().unwrap();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0]["signed_intent"], exposure.intent_id().unwrap());
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn different_final_intent_cannot_consume_reservation() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert_different_final_intent_cannot_consume_reservation().await;
    }

    async fn assert_different_final_intent_cannot_consume_reservation() {
        use crate::signed_intent::test_helpers::intent_fixture_kind;
        use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, StateKey};
        use stellar_agent_core::policy::v1::{CheckedSizing, SizingBasis};
        use stellar_xdr::*;
        let cases = [
            "address_form",
            "credential",
            "nonce",
            "expiration",
            "invocation",
            "context_rule_ids",
            "external_verifier",
            "external_key",
            "delegated",
            "host_invocation",
            "envelope_source",
            "envelope_sequence",
            "duplicate",
            "added",
            "removed",
            "legs",
            "chain",
            "operation_source",
            "envelope_bound_missing",
            "envelope_bound_zero",
            "envelope_bound_smaller",
            "envelope_bound_larger",
            "purpose",
        ];
        let mut mismatches = Vec::new();
        for case in cases {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let profile = Profile::builder_testnet_named(
                "intent",
                "binding",
                "account",
                "binding-nonce",
                "account",
            )
            .build();
            let window = PersistedWindowStore::at_path(dir.path().join("intent.window"));
            let receipts = ReceiptStore::open_at(dir.path(), "intent").unwrap();
            let (fixture, mut envelope) = intent_fixture_kind(2);
            let TransactionEnvelope::Tx(tx) = &mut envelope else {
                unreachable!()
            };
            tx.tx.cond = Preconditions::V2(PreconditionsV2 {
                time_bounds: None,
                ledger_bounds: Some(LedgerBounds {
                    min_ledger: 0,
                    max_ledger: 50,
                }),
                min_seq_num: None,
                min_seq_age: Duration(0),
                min_seq_ledger_gap: 0,
                extra_signers: VecM::default(),
            });
            let OperationBody::InvokeHostFunction(op) = &tx.tx.operations[0].body else {
                unreachable!()
            };
            let plan = fixture
                .with_envelope_max_ledger(50)
                .unwrap()
                .classify_purpose(&op.host_function, None)
                .unwrap();
            assert_eq!(
                plan.purpose(),
                Some(&crate::signed_intent::IntentPurpose::Invoke)
            );
            assert_eq!(
                plan.subjects()
                    .iter()
                    .filter_map(crate::IntentSubject::expiration)
                    .max(),
                Some(100)
            );
            assert_eq!(plan.check_envelope(&envelope), Ok(()));
            let entries = plan.legs().to_vec();
            let sizing =
                CheckedSizing::for_test(SizingBasis::MeasuredValue, entries.clone()).unwrap();
            let mut recorder = WalletSubmissionRecorder::new(
                &profile,
                "intent",
                "test",
                Some("stellar:testnet".into()),
                PolicyDecision::Allow,
                vec![],
                entries,
                receipts,
                window.clone(),
                None,
                None,
                "request",
                1000,
            )
            .with_signing_sizing(sizing);
            let exposure = recorder.admit_signed_intent(&plan).await.unwrap().expose();
            let before = std::fs::read(window.path()).unwrap();
            let TransactionEnvelope::Tx(tx) = &mut envelope else {
                unreachable!()
            };
            if case == "envelope_source" {
                tx.tx.source_account = MuxedAccount::Ed25519(Uint256([9; 32]));
            }
            if case == "envelope_sequence" {
                tx.tx.seq_num.0 += 1;
            }
            if case.starts_with("envelope_bound_") {
                let Preconditions::V2(conditions) = &mut tx.tx.cond else {
                    unreachable!()
                };
                conditions.ledger_bounds = match case {
                    "envelope_bound_missing" => None,
                    _ => Some(LedgerBounds {
                        min_ledger: 0,
                        max_ledger: match case {
                            "envelope_bound_zero" => 0,
                            "envelope_bound_smaller" => 49,
                            _ => 51,
                        },
                    }),
                };
            }
            let mut operations = tx.tx.operations.to_vec();
            if case == "operation_source" {
                operations[0].source_account = Some(MuxedAccount::Ed25519(Uint256([9; 32])));
            }
            let OperationBody::InvokeHostFunction(op) = &mut operations[0].body else {
                unreachable!()
            };
            if case == "host_invocation" || case == "purpose" {
                let HostFunction::InvokeContract(call) = &mut op.host_function else {
                    unreachable!()
                };
                call.function_name = ScSymbol::try_from(if case == "purpose" {
                    "schedule"
                } else {
                    "other"
                })
                .unwrap();
            }
            let mut auth = op.auth.to_vec();
            if case == "duplicate" {
                auth.push(auth[0].clone());
            }
            if case == "added" {
                let mut added = auth[0].clone();
                if let SorobanCredentials::AddressV2(credentials) = &mut added.credentials {
                    credentials.nonce += 1;
                }
                auth.push(added);
            }
            if case == "removed" {
                auth.clear();
            }
            if let Some(entry) = auth.first_mut() {
                if case == "invocation" {
                    entry.root_invocation.sub_invocations =
                        vec![entry.root_invocation.clone()].try_into().unwrap();
                }
                let SorobanCredentials::AddressV2(credentials) = &mut entry.credentials else {
                    unreachable!()
                };
                match case {
                    "credential" => {
                        credentials.address = ScAddress::Contract(ContractId(Hash([9; 32])))
                    }
                    "nonce" => credentials.nonce += 1,
                    "expiration" => credentials.signature_expiration_ledger += 1,
                    "context_rule_ids" | "external_verifier" | "external_key" | "delegated" => {
                        let ScVal::Map(Some(fields)) = &credentials.signature else {
                            unreachable!()
                        };
                        let mut fields = fields.to_vec();
                        if case == "context_rule_ids" {
                            fields[0].val =
                                ScVal::Vec(Some(vec![ScVal::U32(4)].try_into().unwrap()));
                        } else {
                            let ScVal::Map(Some(signers)) = &fields[1].val else {
                                unreachable!()
                            };
                            let mut signers = signers.to_vec();
                            for signer in &mut signers {
                                let ScVal::Vec(Some(key)) = &signer.key else {
                                    unreachable!()
                                };
                                let mut key = key.to_vec();
                                let ScVal::Symbol(tag) = &key[0] else {
                                    unreachable!()
                                };
                                let delegated = tag.0.as_slice() == b"Delegated";
                                if case == "delegated" && delegated {
                                    key[1] = ScVal::Address(ScAddress::Account(AccountId(
                                        PublicKey::PublicKeyTypeEd25519(Uint256([8; 32])),
                                    )));
                                }
                                if case == "external_verifier" && !delegated {
                                    key[1] = ScVal::Address(ScAddress::Contract(ContractId(Hash(
                                        [8; 32],
                                    ))));
                                }
                                if case == "external_key" && !delegated {
                                    key[2] = ScVal::Bytes(ScBytes(vec![8; 32].try_into().unwrap()));
                                }
                                signer.key = ScVal::Vec(Some(key.try_into().unwrap()));
                            }
                            signers.sort_by(|a, b| a.key.cmp(&b.key));
                            fields[1].val = ScVal::Map(Some(signers.try_into().unwrap()));
                        }
                        credentials.signature = ScVal::Map(Some(fields.try_into().unwrap()));
                    }
                    _ => {}
                }
            }
            op.auth = auth.try_into().unwrap();
            if case == "address_form" {
                *op = crate::signed_intent::test_helpers::address_form_invocation();
            }
            tx.tx.operations = operations.try_into().unwrap();
            if case == "legs" {
                let entry = &recorder.window_entries[0];
                recorder.window_entries[0] =
                    stellar_agent_core::policy::v1::criteria::state_store::WindowEntry::new(
                        entry.key().clone(),
                        entry.timestamp_ms(),
                        entry.amount() + 1,
                        entry.limit().clone(),
                    );
            }
            let chain = if case == "chain" {
                stellar_agent_core::profile::caip2::Caip2::Mainnet
            } else {
                stellar_agent_core::profile::caip2::Caip2::Testnet
            };
            let encoded = envelope.to_xdr_base64(Limits::none()).unwrap();
            let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(chain),
                envelope_hash: crate::submit::envelope_hash_hex(&encoded),
                tx_hash: crate::submit::compute_local_tx_hash_hex(
                    &envelope,
                    chain.network_passphrase(),
                )
                .unwrap(),
                source,
                sequence,
                max_time: 0,
                submission_ledger: 1,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };
            let result = recorder
                .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
                .await;
            let expected = match case {
                "address_form" | "credential" | "duplicate" | "added" | "removed" => {
                    "auth_subjects"
                }
                "external_verifier" | "external_key" | "delegated" => "signers",
                "operation_source" => "envelope_source",
                "envelope_bound_missing"
                | "envelope_bound_zero"
                | "envelope_bound_smaller"
                | "envelope_bound_larger" => "expiration",
                other => other,
            };
            let refused = if case == "chain" {
                result
                    .as_ref()
                    .is_err_and(|error| error.code() == "policy.window_chain_mismatch")
            } else {
                matches!(&result, Err(WalletError::Submission(SubmissionError::IntentBindingMismatch { field })) if *field == expected)
            };
            if !refused {
                mismatches.push(format!("{case}: expected {expected}, got {result:?}"));
                continue;
            }
            assert_eq!(std::fs::read(window.path()).unwrap(), before, "{case}");
            assert!(window.pending_reservations(&profile).unwrap().is_empty());
            let intents = window.signed_intents("intent", &profile).unwrap();
            assert_eq!(intents.len(), 1, "{case}");
            assert_eq!(
                intents[0].status, "authorization exposed, submission unknown",
                "{case}"
            );
            let state = PolicyStateStore::new();
            window.load_into("intent", &profile, &state).unwrap();
            assert_eq!(
                state
                    .query_window(
                        &StateKey::new("intent", 1, "native", 60),
                        stellar_agent_core::timefmt::now_unix_ms().unwrap()
                    )
                    .unwrap(),
                (60, 1),
                "{case}"
            );
        }
        assert!(
            mismatches.is_empty(),
            "final facts lack their required refusal: {mismatches:?}"
        );
    }

    #[test]
    fn record_unavailable_carries_the_wire_code() {
        let err = record_unavailable("receipt store is not writable");
        assert_eq!(err.code(), "submission.record_unavailable");
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn scope_refusals_preserve_submission_state_and_warn_for_outcomes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_agent_test_support::log_capture::CaptureWriter;
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut profile =
            Profile::builder_testnet_named("scope-recorder", "s", "a", "n", "a").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let audit = Arc::new(Mutex::new(
            AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
        ));
        let window = PersistedWindowStore::at_path(dir.path().join("state.window"));
        window.record_and_persist(&profile, &[]).unwrap();
        let receipts = ReceiptStore::open_at(dir.path(), "scope-recorder").unwrap();
        let recorder = WalletSubmissionRecorder::new(
            &profile,
            "scope-recorder",
            "stellar_pay_commit",
            Some("stellar:testnet".to_owned()),
            PolicyDecision::Allow,
            vec![],
            vec![],
            receipts.clone(),
            window.clone(),
            Some(audit),
            None,
            "request",
            1_000,
        );
        let mut intent = SubmissionIntent {
            chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Mainnet),
            envelope_hash: "a".repeat(64),
            tx_hash: "b".repeat(64),
            source: stellar_strkey::ed25519::PublicKey([7; 32])
                .to_string()
                .to_string(),
            sequence: 7,
            max_time: 0,
            submission_ledger: 123,
            submission_anchor: None,
            send_by_ms: None,
            destinations: PaymentDestinations::None,
        };
        let audit_before = std::fs::read(&profile.audit_log_path).unwrap();
        let window_before = std::fs::read(dir.path().join("state.window")).unwrap();
        assert_eq!(
            recorder.pre_send(&intent).await.unwrap_err().code(),
            "policy.window_chain_mismatch"
        );
        assert!(receipts.get(&intent.envelope_hash).unwrap().is_none());
        assert_eq!(
            std::fs::read(&profile.audit_log_path).unwrap(),
            audit_before
        );
        assert_eq!(
            std::fs::read(dir.path().join("state.window")).unwrap(),
            window_before
        );
        intent.chain_scope = crate::policy_state::ChainScope::for_chain(Caip2::Testnet);
        recorder.pre_send(&intent).await.unwrap();
        let receipt_before = std::fs::read(receipts.file_path().unwrap()).unwrap();
        let audit_before = std::fs::read(&profile.audit_log_path).unwrap();
        let window_before = std::fs::read(dir.path().join("state.window")).unwrap();
        intent.chain_scope = crate::policy_state::ChainScope::for_chain(Caip2::Mainnet);
        let capture = CaptureWriter::new();
        let _inert = stellar_agent_test_support::log_capture::inert_dispatcher();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .without_time()
                .with_ansi(false)
                .with_writer(capture.clone())
                .finish(),
        );
        for outcome in [
            SubmissionOutcome::Success {
                ledger: Some(124),
                created_at: Some(1),
            },
            SubmissionOutcome::Rejected {
                code: "tx.failed".to_owned(),
                error: "synthetic refusal".to_owned(),
                sequence_unused: true,
            },
        ] {
            capture.clear();
            recorder.outcome(&intent, &outcome).await;
            let log = capture.captured_str();
            assert!(
                log.contains(
                    "outcome not recorded; the receipt and reservation stand until reconciliation"
                ),
                "{log}"
            );
            assert!(
                log.contains("scope-recorder")
                    && log.contains("stellar_pay_commit")
                    && log.contains("ChainMismatch"),
                "{log}"
            );
            assert_eq!(
                std::fs::read(receipts.file_path().unwrap()).unwrap(),
                receipt_before
            );
            assert_eq!(
                std::fs::read(&profile.audit_log_path).unwrap(),
                audit_before
            );
            assert_eq!(
                std::fs::read(dir.path().join("state.window")).unwrap(),
                window_before
            );
        }
        let linked = crate::operation_entry::tests::StoreLinked::new();
        let attempt = linked
            .begin(&mut crate::policy_state::CommittedBatch::default())
            .unwrap();
        let attempt_recorder = WalletSubmissionRecorder::new(
            &linked.fx.profile,
            "ops",
            "stellar_pay_commit",
            Some("stellar:mainnet".to_owned()),
            PolicyDecision::Allow,
            vec![],
            vec![],
            ReceiptStore::open_at(dir.path(), "ops").unwrap(),
            linked.fx.store.clone(),
            Some(Arc::clone(&linked.writer)),
            None,
            "request",
            1_000,
        )
        .with_operation(Some(attempt));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = linked.writer.lock().unwrap();
            std::panic::resume_unwind(Box::new("poison audit writer"));
        }));
        assert!(linked.writer.is_poisoned());
        capture.clear();
        attempt_recorder.end_unsent_attempt("auth.signer_unavailable");
        let log = capture.captured_str();
        assert!(
            log.contains(
                "submission record: the operation attempt's end was not recorded; it stays sending until recovery reads it"
            ),
            "{log}"
        );
        assert!(
            log.contains("ops")
                && log.contains("stellar_pay_commit")
                && log.contains("submission.record_unavailable"),
            "{log}"
        );
        let order = crate::policy_state::BusinessId::parse("order-1").unwrap();
        let stored =
            crate::policy_state::OperationStatus::new(&linked.fx.store, &linked.fx.profile)
                .view(&order)
                .unwrap()
                .unwrap();
        assert_eq!(stored.operation_id, attempt.operation_id);
        assert_eq!(stored.state, OperationState::Sending);
        assert_eq!(stored.attempts, attempt.attempt_index);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn entryless_submission_reads_no_window_state() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::caip2::Caip2;
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut profile =
            Profile::builder_testnet_named("entryless-recorder", "s", "a", "n", "a").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let audit = Arc::new(Mutex::new(
            AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
        ));
        // Any read of this file refuses: the keyring holds no key for it.
        let state = dir.path().join("state.window");
        std::fs::write(&state, b"unverifiable").unwrap();
        let receipts = ReceiptStore::open_at(dir.path(), "entryless-recorder").unwrap();
        let recorder = WalletSubmissionRecorder::new(
            &profile,
            "entryless-recorder",
            "stellar_pay_commit",
            Some("stellar:testnet".to_owned()),
            PolicyDecision::Allow,
            vec![],
            vec![],
            receipts.clone(),
            PersistedWindowStore::at_path(state.clone()),
            Some(audit),
            None,
            "request",
            1_000,
        );
        let intent = SubmissionIntent {
            chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
            envelope_hash: "a".repeat(64),
            tx_hash: "b".repeat(64),
            source: stellar_strkey::ed25519::PublicKey([7; 32])
                .to_string()
                .to_string(),
            sequence: 7,
            max_time: 0,
            submission_ledger: 123,
            submission_anchor: None,
            send_by_ms: None,
            destinations: PaymentDestinations::None,
        };
        recorder.pre_send(&intent).await.unwrap();
        recorder
            .outcome(
                &intent,
                &SubmissionOutcome::Success {
                    ledger: Some(124),
                    created_at: Some(1),
                },
            )
            .await;
        assert_eq!(
            receipts.get(&intent.envelope_hash).unwrap().unwrap().status,
            ReceiptStatus::Success
        );
        assert_eq!(std::fs::read(&state).unwrap(), b"unverifiable");
    }

    /// The provenance the recorder tests attach, and its pending-row form.
    fn test_provenance() -> stellar_agent_core::protected::decision::ProtectedProvenance {
        stellar_agent_core::protected::decision::ProtectedProvenance {
            policy_digest: [3; 32],
            policy_sequence: 4,
            rule_index: 2,
            evaluated_at_ms: 1_000,
        }
    }

    pub(crate) fn test_witness() -> crate::cross_check::CrossCheckWitness {
        crate::cross_check::CrossCheckWitness::for_crate_tests(
            "https://oracle.example",
            123,
            [9; 32],
            vec![stellar_agent_core::cross_check::WitnessEntry::SourceAccount],
        )
    }

    /// Asserts that `row` carries [`test_provenance`]: the policy digest as
    /// lowercase hex and the deciding rule's index.
    fn assert_row_carries_test_provenance(row: &serde_json::Value) {
        assert_eq!(row["policy_digest"], "03".repeat(32), "{row}");
        assert_eq!(row["rule_index"], 2, "{row}");
    }

    /// The pending row carries the witness and the policy provenance whether
    /// the recorder is built directly or assembled from recorder inputs, and
    /// a success writes no submitted row.
    #[tokio::test]
    #[serial_test::serial]
    async fn pending_row_carries_the_witness_and_success_writes_no_submitted_row() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let witness = test_witness();
        for assembled in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut profile =
                Profile::builder_testnet("signer", "witness", "nonce", "witness").build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            let audit = Arc::new(Mutex::new(
                AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
            ));
            let receipts = ReceiptStore::open_at(dir.path(), "witness").unwrap();
            let recorder = if assembled {
                crate::submission_flow::assemble_recorder(
                    crate::submission_flow::RecorderInputs {
                        profile: &profile,
                        profile_name: "witness".to_owned(),
                        tool: "stellar_pay_commit",
                        chain_id: "stellar:testnet".to_owned(),
                        policy_decision: PolicyDecision::Allow,
                        legs: vec![],
                        audit: Some(audit),
                        nonce_id: None,
                        request_id: "request".to_owned(),
                        now_ms: 1_000,
                        provenance: Some(test_provenance()),
                        pre_exposure_ledger: None,
                        observation: None,
                        sac_payment: None,
                    },
                    receipts,
                    None,
                )
            } else {
                WalletSubmissionRecorder::new(
                    &profile,
                    "witness",
                    "stellar_pay_commit",
                    Some("stellar:testnet".to_owned()),
                    PolicyDecision::Allow,
                    vec![],
                    vec![],
                    receipts,
                    PersistedWindowStore::at_path(dir.path().join("window.json")),
                    Some(audit),
                    None,
                    "request",
                    1_000,
                )
                .with_provenance(test_provenance())
            }
            .with_witness(Some(&witness));
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(
                    stellar_agent_core::profile::caip2::Caip2::Testnet,
                ),
                envelope_hash: "a".repeat(64),
                tx_hash: "b".repeat(64),
                source: stellar_strkey::ed25519::PublicKey([7; 32])
                    .to_string()
                    .to_string(),
                sequence: 7,
                max_time: 0,
                submission_ledger: 123,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };
            recorder.pre_send(&intent).await.unwrap();
            recorder
                .outcome(
                    &intent,
                    &SubmissionOutcome::Success {
                        ledger: Some(124),
                        created_at: Some(1),
                    },
                )
                .await;
            let rows: Vec<serde_json::Value> = std::fs::read_to_string(&profile.audit_log_path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(rows.len(), 1, "assembled={assembled}");
            assert_eq!(rows[0]["kind"], "value_action_pending");
            assert_eq!(
                rows[0]["witness"],
                serde_json::to_value(witness.record()).unwrap()
            );
            assert_row_carries_test_provenance(&rows[0]);
        }
    }

    /// An unexposed unsent outcome unwinds before the first send:
    /// the reservation is released, the pending row is settled by
    /// its closing row, no receipt remains, and a new record at the same
    /// source and sequence passes.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_unsent_outcome_unwinds_the_record() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };

        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut profile = Profile::builder_testnet("unsent", "s", "n", "a").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let audit = Arc::new(Mutex::new(
            AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
        ));
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let receipts = ReceiptStore::open_at(dir.path(), "unsent").unwrap();
        let window = PersistedWindowStore::at_path(dir.path().join("unsent.window"));
        let recorder = WalletSubmissionRecorder::new(
            &profile,
            "unsent",
            "stellar_pay_commit",
            Some("stellar:testnet".to_owned()),
            PolicyDecision::Allow,
            vec![],
            vec![WindowEntry::new(
                StateKey::new("unsent", 1, "native", 86_400),
                now,
                10,
                WindowLimit::Amount {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000,
                },
            )],
            receipts.clone(),
            window.clone(),
            Some(audit.clone()),
            None,
            "request",
            now,
        );
        let intent = |envelope_hash: &str, tx_hash: &str| SubmissionIntent {
            chain_scope: crate::policy_state::ChainScope::for_chain(
                stellar_agent_core::profile::caip2::Caip2::Testnet,
            ),
            envelope_hash: envelope_hash.repeat(32),
            tx_hash: tx_hash.repeat(32),
            source: format!("{}", stellar_strkey::ed25519::PublicKey([7; 32])),
            sequence: 7,
            max_time: 0,
            submission_ledger: 123,
            submission_anchor: None,
            send_by_ms: Some(now + 1_000),
            destinations: PaymentDestinations::None,
        };
        let unsent = intent("7a", "8b");
        recorder.pre_send(&unsent).await.unwrap();
        assert!(
            receipts
                .get(&unsent.envelope_hash)
                .unwrap()
                .unwrap()
                .submitted
        );
        assert_eq!(window.pending_reservations(&profile).unwrap().len(), 1);

        recorder
            .outcome(
                &unsent,
                &SubmissionOutcome::NotSent {
                    code: "network.rpc_timeout".to_owned(),
                    error: "nothing was sent".to_owned(),
                },
            )
            .await;

        assert!(
            window.pending_reservations(&profile).unwrap().is_empty(),
            "the reservation is released"
        );
        assert!(matches!(
            try_value_action_settlement(&audit.lock().unwrap(), &unsent.envelope_hash).unwrap(),
            ValueActionSettlement::Settled
        ));
        assert!(
            receipts.get(&unsent.envelope_hash).unwrap().is_none(),
            "no receipt remains"
        );
        let rows: Vec<serde_json::Value> = std::fs::read_to_string(&profile.audit_log_path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[0]["kind"], "value_action_pending");
        assert_eq!(rows[1]["kind"], "value_action_failed");
        assert_eq!(rows[1]["code"], "network.rpc_timeout");

        let rebuilt = intent("9c", "ad");
        recorder
            .pre_send(&rebuilt)
            .await
            .expect("the source and sequence are free again");
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn contract_submission_recovery_retains_exact_provenance() {
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::caip2::Caip2;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let _clock = crate::clock::set_now_ms_for_test(1000);
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let (payment, envelope, original) = contract_submission(Caip2::Testnet);
        let value = stellar_agent_core::policy::v1::value::derive_value_class(
            "stellar_pay_commit",
            &payment.policy_args(),
        );
        let leg = ValueLegRecord::from_payment_leg(value.sole_value_leg().unwrap()).unwrap();
        assert_eq!(
            leg.destination_sha256.as_deref(),
            Some("141bc40836f98ac606b04502c74283d06d6b427ed329bac4686a38b6d5c108d8")
        );
        let intent = original.clone().with_sac_payment(&payment).unwrap();
        let expected = PaymentDestinations::Single(
            "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ".into(),
        );
        assert_eq!(intent.destinations, expected);
        let stellar_xdr::OperationBody::InvokeHostFunction(op) =
            &payment.transaction().operations[0].body
        else {
            unreachable!("SAC invocation");
        };
        let plan = crate::SignedIntentPlan::new(
            Caip2::Testnet.network_passphrase(),
            &original.source,
            &original.source,
            original.sequence,
            crate::intent_xdr_hash(&op.host_function).unwrap(),
            op.auth
                .iter()
                .map(|entry| crate::IntentSubject::of_entry(entry, &original.source).unwrap())
                .collect(),
            None,
        )
        .unwrap();
        for defect in 0..4 {
            let mut changed = original.clone();
            match defect {
                0 => {
                    changed.chain_scope = crate::policy_state::ChainScope::for_chain(Caip2::Mainnet)
                }
                1 => changed.source = format!("{}", stellar_strkey::ed25519::PublicKey([9; 32])),
                2 => changed.sequence += 1,
                _ => changed.tx_hash = "00".repeat(32),
            }
            assert_eq!(
                changed.with_sac_payment(&payment).unwrap_err().code(),
                "validation.contract_payment_invalid"
            );
        }
        for outcome in [
            SubmissionOutcome::TransportAfterSend {
                error: "response lost".into(),
            },
            SubmissionOutcome::Rejected {
                code: "network.refused".into(),
                error: "refused".into(),
                sequence_unused: true,
            },
            SubmissionOutcome::Timeout {
                tx_hash: intent.tx_hash.clone(),
            },
            SubmissionOutcome::Success {
                ledger: Some(124),
                created_at: Some(1),
            },
            SubmissionOutcome::NotSent {
                code: "network.refused".into(),
                error: "no attempt".into(),
            },
        ] {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let mut profile = Profile::builder_testnet("contract", "s", "n", "a").build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            let audit = Arc::new(Mutex::new(
                AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
            ));
            let receipts = ReceiptStore::open_at(dir.path(), "contract").unwrap();
            let window = PersistedWindowStore::at_path(dir.path().join("contract.window"));
            let make = || {
                WalletSubmissionRecorder::new(
                    &profile,
                    "contract",
                    "stellar_pay_commit",
                    Some("stellar:testnet".into()),
                    PolicyDecision::Allow,
                    vec![leg.clone()],
                    vec![WindowEntry::new(
                        StateKey::new("contract", 1, "native", 86_400),
                        1000,
                        1,
                        WindowLimit::Amount {
                            asset: "native".into(),
                            window: "1d".into(),
                            max_stroops: 1000,
                        },
                    )],
                    ReceiptStore::open_at(dir.path(), "contract").unwrap(),
                    PersistedWindowStore::at_path(dir.path().join("contract.window")),
                    Some(audit.clone()),
                    None,
                    "request",
                    1000,
                )
                .with_sac_payment(payment.clone())
            };
            let recorder = make();
            let mut sends = 0;
            let exposure = crate::IntentProof::new(None, plan.clone()).expose();
            recorder
                .pre_send_bound(&original, &crate::IntentBinding::new(&exposure, &envelope))
                .await
                .unwrap();
            sends += 1;
            let mut wrong = original.clone();
            wrong.tx_hash = "00".repeat(32);
            assert_eq!(
                recorder.pre_send(&wrong).await.unwrap_err().code(),
                "validation.contract_payment_invalid"
            );
            let linked = crate::IntentProof::new(Some("unrelated".into()), plan.clone()).expose();
            assert_eq!(
                recorder
                    .pre_send_bound(&wrong, &crate::IntentBinding::new(&linked, &envelope))
                    .await
                    .unwrap_err()
                    .code(),
                "validation.contract_payment_invalid"
            );
            recorder
                .outcome(
                    &wrong,
                    &SubmissionOutcome::Success {
                        ledger: Some(999),
                        created_at: None,
                    },
                )
                .await;
            assert_eq!(
                receipts.get(&intent.envelope_hash).unwrap().unwrap().status,
                ReceiptStatus::Pending
            );
            recorder.outcome(&original, &outcome).await;
            if matches!(outcome, SubmissionOutcome::Success { .. }) {
                std::fs::write(receipts.file_path().unwrap(), b"{}").unwrap();
                assert!(receipts.get(&intent.envelope_hash).unwrap().is_none());
                recorder.outcome(&original, &outcome).await;
                assert_eq!(
                    receipts
                        .get(&intent.envelope_hash)
                        .unwrap()
                        .unwrap()
                        .destinations,
                    expected,
                    "a missing receipt is rebuilt with the verified destination"
                );
            }
            if !matches!(outcome, SubmissionOutcome::Success { .. }) {
                assert!(
                    window
                        .holds_reservation(&profile, &intent.envelope_hash)
                        .unwrap(),
                    "uncertain C send retains its hold"
                );
            }
            if matches!(outcome, SubmissionOutcome::NotSent { .. }) {
                let receipt = receipts.get(&intent.envelope_hash).unwrap().unwrap();
                assert_eq!(receipt.status, ReceiptStatus::Pending);
                assert!(receipt.submitted, "an exposed refusal keeps its receipt");
                assert!(matches!(
                    try_value_action_settlement(&audit.lock().unwrap(), &intent.envelope_hash)
                        .unwrap(),
                    ValueActionSettlement::Owed(_)
                ));
            }
            drop(recorder);
            let reopened = make();
            match reopened.pre_send(&original).await {
                Ok(()) => sends += 1,
                Err(error) => assert_eq!(error.code(), "submission.tx_already_submitted"),
            }
            assert_eq!(sends, 1);
            let state =
                stellar_agent_core::policy::v1::criteria::state_store::PolicyStateStore::new();
            window
                .load_into_at("contract", &profile, &state, 1000)
                .unwrap();
            assert_eq!(
                state
                    .query_window(&StateKey::new("contract", 1, "native", 86_400), 1000)
                    .unwrap(),
                (1, 1),
                "one debit after retry"
            );
            assert_eq!(
                receipts
                    .get(&intent.envelope_hash)
                    .unwrap()
                    .unwrap()
                    .destinations,
                expected
            );
            if !matches!(outcome, SubmissionOutcome::Success { .. }) {
                let held = window.pending_reservations(&profile).unwrap();
                assert_eq!(held.len(), 1);
                assert_eq!(held[0].destinations, expected);
            }
            let rows = std::fs::read_to_string(&profile.audit_log_path).unwrap();
            assert_eq!(rows.matches("value_action_pending").count(), 1);
            if matches!(outcome, SubmissionOutcome::NotSent { .. }) {
                assert!(!rows.contains("value_action_failed"), "{rows}");
            }
            assert!(
                rows.contains("141bc40836f98ac606b04502c74283d06d6b427ed329bac4686a38b6d5c108d8")
            );
            assert!(!rows.contains("CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ"));
        }
    }

    fn contract_submission(
        chain: stellar_agent_core::profile::caip2::Caip2,
    ) -> (
        stellar_agent_core::sac_payment::VerifiedSacPayment,
        stellar_xdr::TransactionEnvelope,
        SubmissionIntent,
    ) {
        use stellar_agent_core::approval::{ApprovalKind, IntentAsset, fixtures};
        use stellar_xdr::{Limits, ReadXdr};
        let sample = fixtures::sac_payment_pending(chain, IntentAsset::Native);
        let ApprovalKind::PaymentSimulated {
            envelope_xdr_b64,
            sac_payment_context: Some(context),
            ..
        } = &sample.kind
        else {
            unreachable!("SAC fixture");
        };
        let payment =
            stellar_agent_core::sac_payment::verify_sac_payment(envelope_xdr_b64, context).unwrap();
        let envelope =
            stellar_xdr::TransactionEnvelope::from_xdr_base64(envelope_xdr_b64, Limits::none())
                .unwrap();
        let intent = SubmissionIntent {
            chain_scope: crate::policy_state::ChainScope::for_chain(chain),
            envelope_hash: crate::submit::envelope_hash_hex(envelope_xdr_b64),
            tx_hash: crate::submit::compute_local_tx_hash_hex(
                &envelope,
                chain.network_passphrase(),
            )
            .unwrap(),
            source: payment.summary().source,
            sequence: payment.transaction().seq_num.0,
            max_time: 0,
            submission_ledger: 123,
            submission_anchor: None,
            send_by_ms: None,
            destinations: PaymentDestinations::None,
        };
        (payment, envelope, intent)
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn contract_bound_submission_projects_an_admitted_intent() {
        use stellar_agent_core::policy::v1::{CheckedSizing, SizingBasis};
        use stellar_agent_core::profile::caip2::Caip2;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let _clock = crate::clock::set_now_ms_for_test(1000);
        let (payment, envelope, original) = contract_submission(Caip2::Testnet);
        let stellar_xdr::OperationBody::InvokeHostFunction(op) =
            &payment.transaction().operations[0].body
        else {
            unreachable!("SAC invocation");
        };
        let plan = crate::SignedIntentPlan::new(
            Caip2::Testnet.network_passphrase(),
            &original.source,
            &original.source,
            original.sequence,
            crate::intent_xdr_hash(&op.host_function).unwrap(),
            op.auth
                .iter()
                .map(|entry| crate::IntentSubject::of_entry(entry, &original.source).unwrap())
                .collect(),
            None,
        )
        .unwrap();
        let profile = Profile::builder_testnet("contract", "s", "n", "a").build();
        let dir = tempfile::tempdir().unwrap();
        let receipts = ReceiptStore::open_at(dir.path(), "contract").unwrap();
        let window = PersistedWindowStore::at_path(dir.path().join("contract.window"));
        let entries = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60)
            .0
            .legs()
            .to_vec();
        let recorder = WalletSubmissionRecorder::new(
            &profile,
            "contract",
            "stellar_pay_commit",
            Some("stellar:testnet".into()),
            PolicyDecision::Allow,
            vec![],
            entries.clone(),
            receipts.clone(),
            window.clone(),
            None,
            None,
            "request",
            1000,
        )
        .with_signing_sizing(CheckedSizing::for_test(SizingBasis::MeasuredValue, entries).unwrap())
        .with_sac_payment(payment.clone());
        let exposure = recorder.admit_signed_intent(&plan).await.unwrap().expose();
        assert!(exposure.intent_id().is_some(), "the intent is admitted");
        recorder
            .pre_send_bound(&original, &crate::IntentBinding::new(&exposure, &envelope))
            .await
            .unwrap();
        assert_eq!(
            receipts
                .get(&original.envelope_hash)
                .unwrap()
                .unwrap()
                .destinations,
            PaymentDestinations::from_sac_payment(&payment)
        );
    }

    fn insert_pending_approval(
        dir: &std::path::Path,
        profile_name: &str,
        source: &str,
        envelope_bytes: &[u8],
    ) -> (std::path::PathBuf, std::path::PathBuf, String) {
        use stellar_agent_core::approval::{PendingApproval, PendingApprovalStore};
        let approvals_dir = dir.join("approvals");
        let approval_path = approvals_dir.join(format!("{profile_name}.toml"));
        let approval_entry = PendingApproval::new_payment_pending(
            "b64xdr".to_owned(),
            envelope_bytes,
            source.to_owned(),
            1_000_000,
            "XLM".to_owned(),
            None,
            100,
            1,
            "1000".to_owned(),
            600_000,
        )
        .unwrap();
        let nonce = approval_entry.approval_nonce.clone();
        {
            let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
            let created = approval_entry.created_at_unix_ms;
            inbox.insert(approval_entry, created).unwrap();
        }
        (approvals_dir, approval_path, nonce)
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn identityless_exposure_checks_plan_and_retains_on_not_sent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::approval::{ApprovalKind, ConsumedOutcome, PendingApprovalStore};
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_xdr::TransactionEnvelope;

        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut profile = Profile::builder_testnet("exposed-no-id", "s", "n", "a").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let audit = Arc::new(Mutex::new(
            AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
        ));
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let receipts = ReceiptStore::open_at(dir.path(), "exposed-no-id").unwrap();
        let window = PersistedWindowStore::at_path(dir.path().join("exposed-no-id.window"));
        let source_address = stellar_strkey::ed25519::PublicKey([0x21; 32]).to_string();
        let (approvals_dir, approval_path, nonce) = insert_pending_approval(
            dir.path(),
            "exposed-no-id",
            &source_address,
            b"exposed-no-id-envelope",
        );
        let floor = RecordingFloor(Mutex::new(None));
        let recorder = WalletSubmissionRecorder::new(
            &profile,
            "exposed-no-id",
            "stellar_pay_commit",
            Some("stellar:testnet".to_owned()),
            PolicyDecision::RequireApproval,
            vec![],
            vec![WindowEntry::new(
                StateKey::new("exposed-no-id", 1, "native", 86_400),
                now,
                10,
                WindowLimit::Amount {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000,
                },
            )],
            receipts.clone(),
            window.clone(),
            Some(audit.clone()),
            None,
            "request",
            now,
        )
        .with_sequence_floor(Some(&floor))
        .with_approval(Some(ApprovalTombstone {
            store_dir: approvals_dir,
            profile_name: "exposed-no-id".to_owned(),
            approval_nonce: nonce.clone(),
        }));

        let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
        let exposure = crate::IntentProof::new(None, plan).expose();
        assert!(exposure.intent_id().is_none());

        let make_intent = |env: &TransactionEnvelope| {
            let facts =
                crate::BindFacts::from_envelope(env, Caip2::Testnet.network_passphrase()).unwrap();
            let (source, sequence) = crate::submit::replay_identity(env).unwrap();
            SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
                envelope_hash: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source,
                sequence,
                max_time: 0,
                submission_ledger: 123,
                submission_anchor: None,
                send_by_ms: Some(now + 1_000),
                destinations: PaymentDestinations::None,
            }
        };

        let mut wrong = envelope.clone();
        if let TransactionEnvelope::Tx(tx) = &mut wrong {
            tx.tx.seq_num.0 += 1;
        }
        let wrong_intent = make_intent(&wrong);
        let mismatch_err = recorder
            .pre_send_bound(&wrong_intent, &crate::IntentBinding::new(&exposure, &wrong))
            .await
            .unwrap_err();
        assert!(matches!(
            mismatch_err,
            WalletError::Submission(SubmissionError::IntentBindingMismatch {
                field: "envelope_sequence"
            })
        ));
        assert!(receipts.get(&wrong_intent.envelope_hash).unwrap().is_none());

        let intent = make_intent(&envelope);
        recorder
            .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
            .await
            .unwrap();
        recorder
            .outcome(
                &intent,
                &SubmissionOutcome::NotSent {
                    code: "network.rpc_timeout".to_owned(),
                    error: "past send-by".to_owned(),
                },
            )
            .await;

        let receipt = receipts.get(&intent.envelope_hash).unwrap().unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Pending);
        assert!(receipt.submitted);
        assert!(receipt.approval_consumed);
        assert_eq!(window.pending_reservations(&profile).unwrap().len(), 1);
        assert!(matches!(
            try_value_action_settlement(&audit.lock().unwrap(), &intent.envelope_hash).unwrap(),
            ValueActionSettlement::Owed(_)
        ));
        let rows: Vec<serde_json::Value> = std::fs::read_to_string(&profile.audit_log_path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["kind"], "value_action_pending");
        let inbox = PendingApprovalStore::open(approval_path).unwrap();
        assert!(matches!(
            &inbox.get(&nonce).unwrap().kind,
            ApprovalKind::Consumed {
                tx_hash,
                outcome: ConsumedOutcome::Unknown,
                ..
            } if tx_hash == &intent.tx_hash
        ));
        assert_eq!(
            *floor.0.lock().unwrap(),
            Some((intent.source.clone(), intent.sequence))
        );
    }

    #[cfg(feature = "test-helpers")]
    #[tokio::test]
    #[serial_test::serial]
    async fn exposed_pre_send_refusal_retains_written_records() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::approval::{
            ApprovalKind, ConsumedOutcome, PendingApproval, PendingApprovalStore,
        };
        use stellar_agent_core::audit_log::tip_anchor::{
            InMemoryTipAnchorStore, KeyedAuditAccess, TipAnchorStore,
        };
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::caip2::Caip2;

        for with_entries in [false, true] {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let name = if with_entries {
                "exposed-anchor-entries"
            } else {
                "exposed-anchor-empty"
            };
            let mut profile = Profile::builder_testnet(name, "s", "n", "a").build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            let anchor_store = Arc::new(InMemoryTipAnchorStore::new());
            let access = KeyedAuditAccess::new(
                zeroize::Zeroizing::new([0x5c; 32]),
                Arc::clone(&anchor_store) as Arc<dyn TipAnchorStore>,
            );
            let audit = Arc::new(Mutex::new(
                AuditWriter::open(profile.audit_log_path.clone(), Some(access)).unwrap(),
            ));
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let receipts = ReceiptStore::open_at(dir.path(), name).unwrap();
            let window = PersistedWindowStore::at_path(dir.path().join(format!("{name}.window")));
            let approvals_dir = dir.path().join("approvals");
            let approval_path = approvals_dir.join(format!("{name}.toml"));
            let approval_entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"exposed-anchor-envelope",
                stellar_strkey::ed25519::PublicKey([0x22; 32])
                    .to_string()
                    .to_string(),
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                "1000".to_owned(),
                600_000,
            )
            .unwrap();
            let nonce = approval_entry.approval_nonce.clone();
            {
                let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                let created = approval_entry.created_at_unix_ms;
                inbox.insert(approval_entry, created).unwrap();
            }
            let entries = if with_entries {
                vec![WindowEntry::new(
                    StateKey::new(name, 1, "native", 86_400),
                    now,
                    10,
                    WindowLimit::Amount {
                        asset: "native".to_owned(),
                        window: "1d".to_owned(),
                        max_stroops: 1_000,
                    },
                )]
            } else {
                vec![]
            };
            let recorder = WalletSubmissionRecorder::new(
                &profile,
                name,
                "stellar_pay_commit",
                Some("stellar:testnet".to_owned()),
                PolicyDecision::RequireApproval,
                vec![],
                entries,
                receipts.clone(),
                window.clone(),
                Some(audit.clone()),
                None,
                "request",
                now,
            )
            .with_approval(Some(ApprovalTombstone {
                store_dir: approvals_dir,
                profile_name: name.to_owned(),
                approval_nonce: nonce.clone(),
            }));
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let exposure = crate::IntentProof::new(None, plan).expose();
            let facts =
                crate::BindFacts::from_envelope(&envelope, Caip2::Testnet.network_passphrase())
                    .unwrap();
            let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
                envelope_hash: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source,
                sequence,
                max_time: 0,
                submission_ledger: 123,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };

            anchor_store.fail_next_writes(10);
            let err = recorder
                .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
                .await
                .unwrap_err();
            assert_eq!(err.code(), "submission.record_unavailable");
            let receipt = receipts.get(&intent.envelope_hash).unwrap().unwrap();
            assert_eq!(receipt.status, ReceiptStatus::Pending);
            assert!(receipt.submitted);
            assert!(receipt.approval_consumed);
            assert_eq!(
                window.pending_reservations(&profile).unwrap().len(),
                usize::from(with_entries)
            );
            assert!(matches!(
                try_value_action_settlement(&audit.lock().unwrap(), &intent.envelope_hash).unwrap(),
                ValueActionSettlement::Owed(_)
            ));
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(matches!(
                &inbox.get(&nonce).unwrap().kind,
                ApprovalKind::Consumed {
                    tx_hash,
                    outcome: ConsumedOutcome::Unknown,
                    ..
                } if tx_hash == &intent.tx_hash
            ));
        }

        // Sub-case: window_precheck refusal (duplicate reservation) retains receipt and approval.
        {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let mut profile =
                Profile::builder_testnet("exposed-precheck-dup", "s", "n", "a").build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            let audit = Arc::new(Mutex::new(
                AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
            ));
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let receipts = ReceiptStore::open_at(dir.path(), "exposed-precheck-dup").unwrap();
            let window =
                PersistedWindowStore::at_path(dir.path().join("exposed-precheck-dup.window"));
            let approvals_dir = dir.path().join("approvals");
            let approval_path = approvals_dir.join("exposed-precheck-dup.toml");
            let approval_entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"exposed-precheck-envelope",
                format!("{}", stellar_strkey::ed25519::PublicKey([0x23; 32])),
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                "1000".to_owned(),
                600_000,
            )
            .unwrap();
            let nonce = approval_entry.approval_nonce.clone();
            {
                let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                let created = approval_entry.created_at_unix_ms;
                inbox.insert(approval_entry, created).unwrap();
            }
            let entries = vec![WindowEntry::new(
                StateKey::new("exposed-precheck-dup", 1, "native", 86_400),
                now,
                10,
                WindowLimit::Amount {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000,
                },
            )];
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let exposure = crate::IntentProof::new(None, plan).expose();
            let facts =
                crate::BindFacts::from_envelope(&envelope, Caip2::Testnet.network_passphrase())
                    .unwrap();
            let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
                envelope_hash: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source,
                sequence,
                max_time: 0,
                submission_ledger: 123,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };
            let recorder = WalletSubmissionRecorder::new(
                &profile,
                "exposed-precheck-dup",
                "stellar_pay_commit",
                Some("stellar:testnet".to_owned()),
                PolicyDecision::RequireApproval,
                vec![],
                entries.clone(),
                receipts.clone(),
                window.clone(),
                Some(audit.clone()),
                None,
                "request",
                now,
            )
            .with_approval(Some(ApprovalTombstone {
                store_dir: approvals_dir,
                profile_name: "exposed-precheck-dup".to_owned(),
                approval_nonce: nonce.clone(),
            }));
            window
                .record_pending(&profile, &entries, &recorder.reservation(&intent))
                .unwrap();

            let err = recorder
                .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
                .await
                .unwrap_err();
            assert_eq!(err.code(), "submission.tx_already_submitted");
            let receipt = receipts.get(&intent.envelope_hash).unwrap().unwrap();
            assert_eq!(receipt.status, ReceiptStatus::Pending);
            assert!(receipt.submitted);
            assert!(receipt.approval_consumed);
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(matches!(
                &inbox.get(&nonce).unwrap().kind,
                ApprovalKind::Consumed {
                    tx_hash,
                    outcome: ConsumedOutcome::Unknown,
                    ..
                } if tx_hash == &intent.tx_hash
            ));
        }

        // Sub-case: record_pending PolicyDenied retains receipt, pending row, and approval.
        {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let mut profile = Profile::builder_testnet("exposed-cap-denied", "s", "n", "a").build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            let audit = Arc::new(Mutex::new(
                AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
            ));
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let receipts = ReceiptStore::open_at(dir.path(), "exposed-cap-denied").unwrap();
            let window =
                PersistedWindowStore::at_path(dir.path().join("exposed-cap-denied.window"));
            let approvals_dir = dir.path().join("approvals");
            let approval_path = approvals_dir.join("exposed-cap-denied.toml");
            let approval_entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"exposed-cap-envelope",
                format!("{}", stellar_strkey::ed25519::PublicKey([0x24; 32])),
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                "1000".to_owned(),
                600_000,
            )
            .unwrap();
            let nonce = approval_entry.approval_nonce.clone();
            {
                let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                let created = approval_entry.created_at_unix_ms;
                inbox.insert(approval_entry, created).unwrap();
            }
            let recorder = WalletSubmissionRecorder::new(
                &profile,
                "exposed-cap-denied",
                "stellar_pay_commit",
                Some("stellar:testnet".to_owned()),
                PolicyDecision::RequireApproval,
                vec![],
                vec![WindowEntry::new(
                    StateKey::new("exposed-cap-denied", 1, "native", 86_400),
                    now,
                    10,
                    WindowLimit::Amount {
                        asset: "native".to_owned(),
                        window: "1d".to_owned(),
                        max_stroops: 5,
                    },
                )],
                receipts.clone(),
                window.clone(),
                Some(audit.clone()),
                None,
                "request",
                now,
            )
            .with_approval(Some(ApprovalTombstone {
                store_dir: approvals_dir,
                profile_name: "exposed-cap-denied".to_owned(),
                approval_nonce: nonce.clone(),
            }));
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let exposure = crate::IntentProof::new(None, plan).expose();
            let facts =
                crate::BindFacts::from_envelope(&envelope, Caip2::Testnet.network_passphrase())
                    .unwrap();
            let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
                envelope_hash: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source,
                sequence,
                max_time: 0,
                submission_ledger: 123,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };

            let err = recorder
                .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
                .await
                .unwrap_err();
            assert!(matches!(err, WalletError::PolicyDenied { .. }), "{err:?}");
            let receipt = receipts.get(&intent.envelope_hash).unwrap().unwrap();
            assert_eq!(receipt.status, ReceiptStatus::Pending);
            assert!(receipt.submitted);
            assert!(receipt.approval_consumed);
            assert!(matches!(
                try_value_action_settlement(&audit.lock().unwrap(), &intent.envelope_hash).unwrap(),
                ValueActionSettlement::Owed(_)
            ));
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(matches!(
                &inbox.get(&nonce).unwrap().kind,
                ApprovalKind::Consumed {
                    tx_hash,
                    outcome: ConsumedOutcome::Unknown,
                    ..
                } if tx_hash == &intent.tx_hash
            ));
        }

        // Sub-case: write_pending_row failure retains receipt and approval.
        #[cfg(feature = "test-hooks")]
        {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let mut profile =
                Profile::builder_testnet("exposed-pending-row-fail", "s", "n", "a").build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            let audit = Arc::new(Mutex::new(
                AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
            ));
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let receipts = ReceiptStore::open_at(dir.path(), "exposed-pending-row-fail").unwrap();
            let window =
                PersistedWindowStore::at_path(dir.path().join("exposed-pending-row-fail.window"));
            let approvals_dir = dir.path().join("approvals");
            let approval_path = approvals_dir.join("exposed-pending-row-fail.toml");
            let approval_entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"exposed-pending-row-envelope",
                format!("{}", stellar_strkey::ed25519::PublicKey([0x25; 32])),
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                "1000".to_owned(),
                600_000,
            )
            .unwrap();
            let nonce = approval_entry.approval_nonce.clone();
            {
                let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                let created = approval_entry.created_at_unix_ms;
                inbox.insert(approval_entry, created).unwrap();
            }
            let recorder = WalletSubmissionRecorder::new(
                &profile,
                "exposed-pending-row-fail",
                "stellar_pay_commit",
                Some("stellar:testnet".to_owned()),
                PolicyDecision::RequireApproval,
                vec![],
                vec![],
                receipts.clone(),
                window.clone(),
                Some(audit.clone()),
                None,
                "request",
                now,
            )
            .with_approval(Some(ApprovalTombstone {
                store_dir: approvals_dir,
                profile_name: "exposed-pending-row-fail".to_owned(),
                approval_nonce: nonce.clone(),
            }));
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let exposure = crate::IntentProof::new(None, plan).expose();
            let facts =
                crate::BindFacts::from_envelope(&envelope, Caip2::Testnet.network_passphrase())
                    .unwrap();
            let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
                envelope_hash: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source,
                sequence,
                max_time: 0,
                submission_ledger: 123,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };
            let audit_to_poison = Arc::clone(&audit);
            let _hook = observe_pending_writer_for_test(Arc::new(move |_, _| {
                let target = Arc::clone(&audit_to_poison);
                let _ = std::thread::spawn(move || {
                    let _guard = target.lock().unwrap();
                    unreachable!("poison audit mutex");
                })
                .join();
            }));
            let err = recorder
                .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
                .await
                .unwrap_err();
            assert_eq!(err.code(), "submission.record_unavailable");
            let receipt = receipts.get(&intent.envelope_hash).unwrap().unwrap();
            assert_eq!(receipt.status, ReceiptStatus::Pending);
            assert!(receipt.submitted);
            assert!(receipt.approval_consumed);
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(matches!(
                &inbox.get(&nonce).unwrap().kind,
                ApprovalKind::Consumed {
                    tx_hash,
                    outcome: ConsumedOutcome::Unknown,
                    ..
                } if tx_hash == &intent.tx_hash
            ));
        }

        #[cfg(feature = "test-hooks")]
        {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let mut profile = Profile::builder_testnet("exposed-mark-fail", "s", "n", "a").build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            let audit = Arc::new(Mutex::new(
                AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
            ));
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let receipts = ReceiptStore::open_at(dir.path(), "exposed-mark-fail").unwrap();
            let window = PersistedWindowStore::at_path(dir.path().join("exposed-mark-fail.window"));
            let approvals_dir = dir.path().join("approvals");
            let approval_path = approvals_dir.join("exposed-mark-fail.toml");
            let approval_entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"exposed-mark-envelope",
                format!("{}", stellar_strkey::ed25519::PublicKey([0x26; 32])),
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                "1000".to_owned(),
                600_000,
            )
            .unwrap();
            let nonce = approval_entry.approval_nonce.clone();
            {
                let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                let created = approval_entry.created_at_unix_ms;
                inbox.insert(approval_entry, created).unwrap();
            }
            let recorder = WalletSubmissionRecorder::new(
                &profile,
                "exposed-mark-fail",
                "stellar_pay_commit",
                Some("stellar:testnet".to_owned()),
                PolicyDecision::RequireApproval,
                vec![],
                vec![WindowEntry::new(
                    StateKey::new("exposed-mark-fail", 1, "native", 86_400),
                    now,
                    10,
                    WindowLimit::Amount {
                        asset: "native".to_owned(),
                        window: "1d".to_owned(),
                        max_stroops: 1_000,
                    },
                )],
                receipts.clone(),
                window.clone(),
                Some(audit.clone()),
                None,
                "request",
                now,
            )
            .with_approval(Some(ApprovalTombstone {
                store_dir: approvals_dir,
                profile_name: "exposed-mark-fail".to_owned(),
                approval_nonce: nonce.clone(),
            }));
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let exposure = crate::IntentProof::new(None, plan).expose();
            let facts =
                crate::BindFacts::from_envelope(&envelope, Caip2::Testnet.network_passphrase())
                    .unwrap();
            let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
                envelope_hash: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source,
                sequence,
                max_time: 0,
                submission_ledger: 123,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };
            let _reset = stellar_agent_test_support::AtomicBoolGuard::set(&FAIL_MARK_SUBMITTED);
            let err = recorder
                .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
                .await
                .unwrap_err();
            assert_eq!(err.code(), "submission.record_unavailable");
            assert!(receipts.get(&intent.envelope_hash).unwrap().is_some());
            assert_eq!(window.pending_reservations(&profile).unwrap().len(), 1);
            assert!(matches!(
                try_value_action_settlement(&audit.lock().unwrap(), &intent.envelope_hash).unwrap(),
                ValueActionSettlement::Owed(_)
            ));
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(matches!(
                &inbox.get(&nonce).unwrap().kind,
                ApprovalKind::Consumed {
                    tx_hash,
                    outcome: ConsumedOutcome::Unknown,
                    ..
                } if tx_hash == &intent.tx_hash
            ));
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn exposed_mark_failure_branches_consume_or_defer_approval() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::approval::{
            ApprovalKind, ConsumedOutcome, PendingApproval, PendingApprovalStore,
        };
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::caip2::Caip2;

        struct ResetMark;
        impl Drop for ResetMark {
            fn drop(&mut self) {
                TEST_FAIL_MARK_SUBMITTED.set(false);
            }
        }

        // 1. A refused reservation after an exposure keeps the submitted receipt
        // and consumes the approval.
        {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let mut profile =
                Profile::builder_testnet("exposed-retain-mark-fail", "s", "n", "a").build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            let audit = Arc::new(Mutex::new(
                AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
            ));
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let receipts = ReceiptStore::open_at(dir.path(), "exposed-retain-mark-fail").unwrap();
            let window =
                PersistedWindowStore::at_path(dir.path().join("exposed-retain-mark-fail.window"));
            let approvals_dir = dir.path().join("approvals");
            let approval_path = approvals_dir.join("exposed-retain-mark-fail.toml");
            let approval_entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"exposed-retain-mark-envelope",
                format!("{}", stellar_strkey::ed25519::PublicKey([0x27; 32])),
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                "1000".to_owned(),
                600_000,
            )
            .unwrap();
            let nonce = approval_entry.approval_nonce.clone();
            {
                let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                let created = approval_entry.created_at_unix_ms;
                inbox.insert(approval_entry, created).unwrap();
            }
            let recorder = WalletSubmissionRecorder::new(
                &profile,
                "exposed-retain-mark-fail",
                "stellar_pay_commit",
                Some("stellar:testnet".to_owned()),
                PolicyDecision::RequireApproval,
                vec![],
                vec![WindowEntry::new(
                    StateKey::new("exposed-retain-mark-fail", 1, "native", 86_400),
                    now,
                    10,
                    WindowLimit::Amount {
                        asset: "native".to_owned(),
                        window: "1d".to_owned(),
                        max_stroops: 5,
                    },
                )],
                receipts.clone(),
                window.clone(),
                Some(audit.clone()),
                None,
                "request",
                now,
            )
            .with_approval(Some(ApprovalTombstone {
                store_dir: approvals_dir,
                profile_name: "exposed-retain-mark-fail".to_owned(),
                approval_nonce: nonce.clone(),
            }));
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let exposure = crate::IntentProof::new(None, plan).expose();
            let facts =
                crate::BindFacts::from_envelope(&envelope, Caip2::Testnet.network_passphrase())
                    .unwrap();
            let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
                envelope_hash: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source,
                sequence,
                max_time: 0,
                submission_ledger: 123,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };
            let err = recorder
                .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
                .await
                .unwrap_err();
            assert!(matches!(err, WalletError::PolicyDenied { .. }), "{err:?}");
            let receipt = receipts.get(&intent.envelope_hash).unwrap().unwrap();
            assert_eq!(receipt.status, ReceiptStatus::Pending);
            assert!(receipt.submitted);
            assert!(receipt.approval_consumed);
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(matches!(
                &inbox.get(&nonce).unwrap().kind,
                ApprovalKind::Consumed {
                    tx_hash,
                    outcome: ConsumedOutcome::Unknown,
                    ..
                } if tx_hash == &intent.tx_hash
            ));
        }

        // 2. Deferred exposure after mark_submitted failure completes on complete_owed_approval,
        // both when mark_submitted stays failed and when it recovers.
        for still_failing in [true, false] {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let name = if still_failing {
                "exposed-deferred-mark-still-fail"
            } else {
                "exposed-deferred-mark-recover"
            };
            let mut profile = Profile::builder_testnet(name, "s", "n", "a").build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            let audit = Arc::new(Mutex::new(
                AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
            ));
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let receipts = ReceiptStore::open_at(dir.path(), name).unwrap();
            let window = PersistedWindowStore::at_path(dir.path().join(format!("{name}.window")));
            let approvals_dir = dir.path().join("approvals");
            let approval_path = approvals_dir.join(format!("{name}.toml"));
            let approval_entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"exposed-deferred-envelope",
                format!("{}", stellar_strkey::ed25519::PublicKey([0x28; 32])),
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                "1000".to_owned(),
                600_000,
            )
            .unwrap();
            let nonce = approval_entry.approval_nonce.clone();
            {
                let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                let created = approval_entry.created_at_unix_ms;
                inbox.insert(approval_entry, created).unwrap();
            }
            let recorder = WalletSubmissionRecorder::new(
                &profile,
                name,
                "stellar_pay_commit",
                Some("stellar:testnet".to_owned()),
                PolicyDecision::RequireApproval,
                vec![],
                vec![],
                receipts.clone(),
                window,
                Some(audit),
                None,
                "request",
                now,
            )
            .with_approval(Some(ApprovalTombstone {
                store_dir: approvals_dir,
                profile_name: name.to_owned(),
                approval_nonce: nonce.clone(),
            }))
            .with_deferred_approval(true);
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let exposure = crate::IntentProof::new(None, plan).expose();
            let facts =
                crate::BindFacts::from_envelope(&envelope, Caip2::Testnet.network_passphrase())
                    .unwrap();
            let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
                envelope_hash: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source,
                sequence,
                max_time: 0,
                submission_ledger: 123,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };
            let reset = ResetMark;
            TEST_FAIL_MARK_SUBMITTED.set(true);
            let err = recorder
                .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
                .await
                .unwrap_err();
            assert_eq!(err.code(), "submission.record_unavailable");
            assert_eq!(
                recorder
                    .owed_approval
                    .as_ref()
                    .unwrap()
                    .lock()
                    .unwrap()
                    .as_deref(),
                Some(intent.envelope_hash.as_str())
            );
            {
                let inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                assert!(matches!(
                    inbox.get(&nonce).unwrap().kind,
                    ApprovalKind::PaymentSimulated { .. }
                ));
            }
            if !still_failing {
                drop(reset);
            }
            receipts.clear_by_operator(&intent.envelope_hash).unwrap();
            recorder.complete_owed_approval();
            let receipt = receipts.get(&intent.envelope_hash).unwrap().unwrap();
            assert_eq!(receipt.status, ReceiptStatus::ClearedByOperator);
            assert!(receipt.submitted);
            assert!(receipt.approval_consumed);
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(matches!(
                &inbox.get(&nonce).unwrap().kind,
                ApprovalKind::Consumed {
                    tx_hash,
                    outcome: ConsumedOutcome::Unknown,
                    ..
                } if tx_hash == &intent.tx_hash
            ));
        }

        // 3. Approval-store open failure and write failure leave a repairable obligation
        // that both in-process complete_owed_approval and fresh-process repair_approval_consumption complete.
        for (label, cross_process, write_failure) in [
            ("open-fail-in-process", false, false),
            ("open-fail-cross-process", true, false),
            ("write-fail-in-process", false, true),
            ("write-fail-cross-process", true, true),
        ] {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let profile_name = if cross_process { "intent" } else { label };
            let mut profile = if cross_process {
                Profile::builder_testnet_named(
                    "intent", "si-owner", "account", "si-nonce", "account",
                )
                .build()
            } else {
                Profile::builder_testnet(label, "s", "n", "a").build()
            };
            profile.audit_log_path = dir.path().join("audit.jsonl");
            let audit = Arc::new(Mutex::new(
                AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
            ));
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let receipts = ReceiptStore::open_at(dir.path(), profile_name).unwrap();
            let window = PersistedWindowStore::at_path(dir.path().join(format!("{label}.window")));
            let approvals_dir = dir.path().join("approvals");
            let approval_path = approvals_dir.join(format!("{profile_name}.toml"));
            let approval_entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"exposed-store-fail-envelope",
                format!("{}", stellar_strkey::ed25519::PublicKey([0x29; 32])),
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                "1000".to_owned(),
                600_000,
            )
            .unwrap();
            let nonce = approval_entry.approval_nonce.clone();
            {
                let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                let created = approval_entry.created_at_unix_ms;
                inbox.insert(approval_entry, created).unwrap();
            }
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let entries = if cross_process {
                plan.legs().to_vec()
            } else {
                vec![WindowEntry::new(
                    StateKey::new(label, 1, "native", 86_400),
                    now,
                    10,
                    WindowLimit::Amount {
                        asset: "native".to_owned(),
                        window: "1d".to_owned(),
                        max_stroops: 1_000,
                    },
                )]
            };
            let mut recorder = WalletSubmissionRecorder::new(
                &profile,
                profile_name,
                "stellar_pay_commit",
                Some("stellar:testnet".to_owned()),
                PolicyDecision::RequireApproval,
                vec![],
                entries.clone(),
                receipts.clone(),
                window.clone(),
                Some(audit),
                None,
                "request",
                now,
            )
            .with_approval(Some(ApprovalTombstone {
                store_dir: approvals_dir.clone(),
                profile_name: profile_name.to_owned(),
                approval_nonce: nonce.clone(),
            }));
            if cross_process {
                let sizing = stellar_agent_core::policy::v1::CheckedSizing::for_test(
                    stellar_agent_core::policy::v1::SizingBasis::MeasuredValue,
                    entries,
                )
                .unwrap();
                recorder = recorder.with_signing_sizing(sizing);
            }
            let exposure = if cross_process {
                recorder.admit_signed_intent(&plan).await.unwrap().expose()
            } else {
                crate::IntentProof::new(None, plan).expose()
            };
            let facts =
                crate::BindFacts::from_envelope(&envelope, Caip2::Testnet.network_passphrase())
                    .unwrap();
            let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
                envelope_hash: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source,
                sequence,
                max_time: 0,
                submission_ledger: 123,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };
            let _reset = ResetMark;
            TEST_FAIL_MARK_SUBMITTED.set(true);
            let held_approval_lock = if write_failure {
                stellar_agent_core::approval::store::persist_test_seam::fail_call(
                    &approval_path,
                    stellar_agent_core::approval::store::persist_test_seam::PersistCall::CreateTemp,
                    std::io::ErrorKind::PermissionDenied,
                );
                None
            } else {
                Some(PendingApprovalStore::open(approval_path.clone()).unwrap())
            };
            let err = recorder
                .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
                .await
                .unwrap_err();
            assert_eq!(err.code(), "submission.record_unavailable", "{label}");
            drop(held_approval_lock);
            drop(_reset);
            {
                let receipt = receipts.get(&intent.envelope_hash).unwrap().unwrap();
                assert!(receipt.submitted, "{label}");
                assert!(!receipt.approval_consumed, "{label}");
                let inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                assert!(
                    matches!(
                        inbox.get(&nonce).unwrap().kind,
                        ApprovalKind::PaymentSimulated { .. }
                    ),
                    "{label}"
                );
            }
            if cross_process {
                repair_approval_consumption(
                    &receipts,
                    &intent.envelope_hash,
                    &approvals_dir,
                    profile_name,
                    Some((&window, &profile)),
                )
                .unwrap();
            } else {
                recorder.complete_owed_approval();
            }
            let receipt = receipts.get(&intent.envelope_hash).unwrap().unwrap();
            assert!(receipt.submitted, "{label}");
            assert!(receipt.approval_consumed, "{label}");
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(
                matches!(
                    &inbox.get(&nonce).unwrap().kind,
                    ApprovalKind::Consumed {
                        tx_hash,
                        outcome: ConsumedOutcome::Unknown,
                        ..
                    } if tx_hash == &intent.tx_hash
                ),
                "{label}"
            );
        }

        // Unexposed submitted=false receipt without window exposure still returns early on repair.
        {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let profile = Profile::builder_testnet("unexposed-unmarked", "s", "n", "a").build();
            let receipts = ReceiptStore::open_at(dir.path(), "unexposed-unmarked").unwrap();
            let window =
                PersistedWindowStore::at_path(dir.path().join("unexposed-unmarked.window"));
            let approvals_dir = dir.path().join("approvals");
            let approval_path = approvals_dir.join("unexposed-unmarked.toml");
            let approval_entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"unexposed-unmarked-envelope",
                format!("{}", stellar_strkey::ed25519::PublicKey([0x2a; 32])),
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                "1000".to_owned(),
                600_000,
            )
            .unwrap();
            let nonce = approval_entry.approval_nonce.clone();
            {
                let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                let created = approval_entry.created_at_unix_ms;
                inbox.insert(approval_entry, created).unwrap();
            }
            let tx_hash = "c".repeat(64);
            receipts
                .begin_submission_with_approval(
                    stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                    &"d".repeat(64),
                    &tx_hash,
                    &format!("{}", stellar_strkey::ed25519::PublicKey([0x2a; 32])),
                    1,
                    0,
                    123,
                    Some(&nonce),
                )
                .unwrap();
            repair_approval_consumption(
                &receipts,
                &"d".repeat(64),
                &approvals_dir,
                "unexposed-unmarked",
                Some((&window, &profile)),
            )
            .unwrap();
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(matches!(
                inbox.get(&nonce).unwrap().kind,
                ApprovalKind::PaymentSimulated { .. }
            ));
        }

        // Cross-process repair recognizes a bound signed intent even when no
        // window reservation exists for the envelope.
        {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let mut profile = Profile::builder_testnet_named(
                "intent", "si-owner", "account", "si-nonce", "account",
            )
            .build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            let audit = Arc::new(Mutex::new(
                AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
            ));
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let receipts = ReceiptStore::open_at(dir.path(), "intent").unwrap();
            let window = PersistedWindowStore::at_path(dir.path().join("intent.window"));
            let approvals_dir = dir.path().join("approvals");
            let approval_path = approvals_dir.join("intent.toml");
            let approval_entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"bound-only-envelope",
                format!("{}", stellar_strkey::ed25519::PublicKey([0x2b; 32])),
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                "1000".to_owned(),
                600_000,
            )
            .unwrap();
            let nonce = approval_entry.approval_nonce.clone();
            {
                let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                let created = approval_entry.created_at_unix_ms;
                inbox.insert(approval_entry, created).unwrap();
            }
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let entries = plan.legs().to_vec();
            let sizing = stellar_agent_core::policy::v1::CheckedSizing::for_test(
                stellar_agent_core::policy::v1::SizingBasis::MeasuredValue,
                entries.clone(),
            )
            .unwrap();
            let recorder = WalletSubmissionRecorder::new(
                &profile,
                "intent",
                "stellar_pay_commit",
                Some("stellar:testnet".to_owned()),
                PolicyDecision::RequireApproval,
                vec![],
                entries.clone(),
                receipts.clone(),
                window.clone(),
                Some(audit),
                None,
                "request",
                now,
            )
            .with_signing_sizing(sizing);
            let exposure = recorder.admit_signed_intent(&plan).await.unwrap().expose();
            let intent_id = exposure.intent_id().unwrap();
            let facts =
                crate::BindFacts::from_envelope(&envelope, Caip2::Testnet.network_passphrase())
                    .unwrap();
            window
                .bind_signed_intent(&profile, intent_id, &facts, &entries)
                .unwrap();
            let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
            receipts
                .begin_submission_with_approval(
                    stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                    &facts.envelope_hash,
                    &facts.tx_hash,
                    &source,
                    sequence,
                    0,
                    123,
                    Some(&nonce),
                )
                .unwrap();
            assert!(
                !window
                    .holds_reservation(&profile, &facts.envelope_hash)
                    .unwrap()
            );
            assert!(
                !receipts
                    .get(&facts.envelope_hash)
                    .unwrap()
                    .unwrap()
                    .submitted
            );
            repair_approval_consumption(
                &receipts,
                &facts.envelope_hash,
                &approvals_dir,
                "intent",
                Some((&window, &profile)),
            )
            .unwrap();
            let receipt = receipts.get(&facts.envelope_hash).unwrap().unwrap();
            assert!(receipt.submitted);
            assert!(receipt.approval_consumed);
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(matches!(
                &inbox.get(&nonce).unwrap().kind,
                ApprovalKind::Consumed {
                    tx_hash,
                    outcome: ConsumedOutcome::Unknown,
                    ..
                } if tx_hash == &facts.tx_hash
            ));
        }
    }

    #[test]
    #[serial_test::serial]
    fn unexposed_pending_reservation_repair_leaves_receipt_abandonable() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::approval::{ApprovalKind, PendingApproval, PendingApprovalStore};
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::caip2::Caip2;

        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let profile_name = "unexposed-reserved";
        let profile = Profile::builder_testnet(profile_name, "s", "n", "a").build();
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let receipts = ReceiptStore::open_at(dir.path(), profile_name).unwrap();
        let window =
            PersistedWindowStore::at_path(dir.path().join(format!("{profile_name}.window")));
        let approvals_dir = dir.path().join("approvals");
        let approval_path = approvals_dir.join(format!("{profile_name}.toml"));
        let source = format!("{}", stellar_strkey::ed25519::PublicKey([0x2d; 32]));
        let approval_entry = PendingApproval::new_payment_pending(
            "b64xdr".to_owned(),
            b"unexposed-reserved-envelope",
            source.clone(),
            1_000_000,
            "XLM".to_owned(),
            None,
            100,
            1,
            "1000".to_owned(),
            600_000,
        )
        .unwrap();
        let nonce = approval_entry.approval_nonce.clone();
        {
            let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
            let created = approval_entry.created_at_unix_ms;
            inbox.insert(approval_entry, created).unwrap();
        }
        let envelope_hash = "e".repeat(64);
        let tx_hash = "f".repeat(64);
        receipts
            .begin_submission_with_approval(
                stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                &envelope_hash,
                &tx_hash,
                &source,
                1,
                0,
                123,
                Some(&nonce),
            )
            .unwrap();
        let entries = vec![WindowEntry::new(
            StateKey::new(profile_name, 1, "native", 86_400),
            now,
            10,
            WindowLimit::Amount {
                asset: "native".to_owned(),
                window: "1d".to_owned(),
                max_stroops: 1_000,
            },
        )];
        let hold = crate::policy_state::SubmissionHold {
            chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
            destinations: PaymentDestinations::None,
            id: envelope_hash.clone(),
            tx_hash,
            source,
            sequence: 1,
            max_time: 0,
            pending_since_ms: now,
            submission_ledger: 123,
            submission_anchor: None,
            operator_required: false,
        };
        let _unsent = window
            .record_pending_unsent(&profile, &entries, &hold)
            .unwrap();
        assert!(window.holds_reservation(&profile, &envelope_hash).unwrap());
        assert!(!receipts.get(&envelope_hash).unwrap().unwrap().submitted);

        repair_approval_consumption(
            &receipts,
            &envelope_hash,
            &approvals_dir,
            profile_name,
            Some((&window, &profile)),
        )
        .unwrap();

        let receipt = receipts.get(&envelope_hash).unwrap().unwrap();
        assert!(!receipt.submitted);
        assert!(!receipt.approval_consumed);
        let inbox = PendingApprovalStore::open(approval_path).unwrap();
        assert!(matches!(
            inbox.get(&nonce).unwrap().kind,
            ApprovalKind::PaymentSimulated { .. }
        ));

        receipts.abandon_pre_submit(&envelope_hash).unwrap();
        assert!(receipts.get(&envelope_hash).unwrap().is_none());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn identityless_exposed_receipt_guard_refuses_second_commit_after_repair() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::approval::{ApprovalKind, PendingApproval, PendingApprovalStore};
        use stellar_agent_core::profile::caip2::Caip2;

        struct ResetMark;
        impl Drop for ResetMark {
            fn drop(&mut self) {
                TEST_FAIL_MARK_SUBMITTED.set(false);
            }
        }

        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let profile_name = "identityless-guard";
        let mut profile = Profile::builder_testnet(profile_name, "s", "n", "a").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let audit = Arc::new(Mutex::new(
            AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
        ));
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let receipts = ReceiptStore::open_at(dir.path(), profile_name).unwrap();
        let window =
            PersistedWindowStore::at_path(dir.path().join(format!("{profile_name}.window")));
        let approvals_dir = dir.path().join("approvals");
        let approval_path = approvals_dir.join(format!("{profile_name}.toml"));
        let approval_entry = PendingApproval::new_payment_pending(
            "b64xdr".to_owned(),
            b"identityless-guard-envelope",
            format!("{}", stellar_strkey::ed25519::PublicKey([0x2e; 32])),
            1_000_000,
            "XLM".to_owned(),
            None,
            100,
            1,
            "1000".to_owned(),
            600_000,
        )
        .unwrap();
        let nonce = approval_entry.approval_nonce.clone();
        {
            let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
            let created = approval_entry.created_at_unix_ms;
            inbox.insert(approval_entry, created).unwrap();
        }
        let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
        let exposure = crate::IntentProof::new(None, plan).expose();
        assert!(exposure.intent_id().is_none());
        let facts = crate::BindFacts::from_envelope(&envelope, Caip2::Testnet.network_passphrase())
            .unwrap();
        let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
        let first_intent = SubmissionIntent {
            chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
            envelope_hash: facts.envelope_hash,
            tx_hash: facts.tx_hash,
            source,
            sequence,
            max_time: 0,
            submission_ledger: 123,
            submission_anchor: None,
            send_by_ms: None,
            destinations: PaymentDestinations::None,
        };
        {
            let first_recorder = WalletSubmissionRecorder::new(
                &profile,
                profile_name,
                "stellar_pay_commit",
                Some("stellar:testnet".to_owned()),
                PolicyDecision::RequireApproval,
                vec![],
                vec![],
                receipts.clone(),
                window.clone(),
                Some(Arc::clone(&audit)),
                None,
                "request-1",
                now,
            )
            .with_approval(Some(ApprovalTombstone {
                store_dir: approvals_dir.clone(),
                profile_name: profile_name.to_owned(),
                approval_nonce: nonce.clone(),
            }));
            let _reset = ResetMark;
            TEST_FAIL_MARK_SUBMITTED.set(true);
            let held_approval_lock = PendingApprovalStore::open(approval_path.clone()).unwrap();
            let err = first_recorder
                .pre_send_bound(
                    &first_intent,
                    &crate::IntentBinding::new(&exposure, &envelope),
                )
                .await
                .unwrap_err();
            assert_eq!(err.code(), "submission.record_unavailable");
            drop(held_approval_lock);
        }
        assert!(
            !window
                .holds_reservation(&profile, &first_intent.envelope_hash)
                .unwrap()
        );
        repair_approval_consumption(
            &receipts,
            &first_intent.envelope_hash,
            &approvals_dir,
            profile_name,
            Some((&window, &profile)),
        )
        .unwrap();

        let retained = receipts.get(&first_intent.envelope_hash).unwrap().unwrap();
        assert!(retained.submitted);
        assert!(retained.approval_consumed);
        assert_eq!(retained.approval_nonce.as_deref(), Some(nonce.as_str()));
        {
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(matches!(
                &inbox.get(&nonce).unwrap().kind,
                ApprovalKind::Consumed { tx_hash, .. } if tx_hash == &first_intent.tx_hash
            ));
        }

        // The receipt guard still blocks a second commit of the same approval.
        let lineage = crate::policy_state::ApprovalLineage::new(&window, &profile, None);
        let holder = receipts
            .find_approval_holder(&nonce, &lineage)
            .unwrap()
            .unwrap();
        assert_eq!(holder.envelope_hash, first_intent.envelope_hash);

        let (second_plan, second_envelope) =
            crate::signed_intent::test_helpers::intent_fixture_plan(2, 60);
        let second_exposure = crate::IntentProof::new(None, second_plan).expose();
        let second_facts =
            crate::BindFacts::from_envelope(&second_envelope, Caip2::Testnet.network_passphrase())
                .unwrap();
        let (second_source, second_sequence) =
            crate::submit::replay_identity(&second_envelope).unwrap();
        assert_ne!(second_facts.envelope_hash, first_intent.envelope_hash);
        assert_ne!(second_sequence, first_intent.sequence);
        let second_intent = SubmissionIntent {
            chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
            envelope_hash: second_facts.envelope_hash,
            tx_hash: second_facts.tx_hash,
            source: second_source,
            sequence: second_sequence,
            max_time: 0,
            submission_ledger: 124,
            submission_anchor: None,
            send_by_ms: None,
            destinations: PaymentDestinations::None,
        };
        let second_recorder = WalletSubmissionRecorder::new(
            &profile,
            profile_name,
            "stellar_pay_commit",
            Some("stellar:testnet".to_owned()),
            PolicyDecision::RequireApproval,
            vec![],
            vec![],
            receipts.clone(),
            window,
            Some(audit),
            None,
            "request-2",
            now,
        )
        .with_approval(Some(ApprovalTombstone {
            store_dir: approvals_dir,
            profile_name: profile_name.to_owned(),
            approval_nonce: nonce,
        }));
        let err = second_recorder.pre_send(&second_intent).await.unwrap_err();
        assert_eq!(err.code(), "submission.tx_already_submitted");
        assert!(
            matches!(
                err,
                WalletError::Submission(SubmissionError::TxAlreadySubmitted { ref hash })
                    if hash == &first_intent.tx_hash
            ),
            "{err:?}"
        );
        let err_bound = second_recorder
            .pre_send_bound(
                &second_intent,
                &crate::IntentBinding::new(&second_exposure, &second_envelope),
            )
            .await
            .unwrap_err();
        assert_eq!(err_bound.code(), "submission.tx_already_submitted");
        assert!(
            receipts
                .get(&second_intent.envelope_hash)
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn exposed_anchor_and_receipt_claim_failures_retain_records_and_spend_approval() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::approval::{
            ApprovalKind, ConsumedOutcome, PendingApproval, PendingApprovalStore,
        };
        use stellar_agent_core::audit_log::tip_anchor::{
            InMemoryTipAnchorStore, KeyedAuditAccess, TipAnchorStore,
        };
        use stellar_agent_core::audit_log::{
            AuditEntry, NewToolInvocation,
            reader::{ValueActionSettlement, try_value_action_settlement},
        };
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::policy::v1::{CheckedSizing, SizingBasis};
        use stellar_agent_core::profile::caip2::Caip2;

        // 1. Anchor check failure at pre_send_bound (truncated log and behind anchor)
        // retains receipt, reservation, bound intent, and consumes approval, with and without durable intent_id.
        for (bound, behind) in [(true, false), (false, false), (false, true)] {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let mut profile = Profile::builder_testnet_named(
                "intent",
                "anchor-owner",
                "account",
                "anchor-nonce",
                "account",
            )
            .build();
            let audit_path = dir.path().join("audit.jsonl");
            profile.audit_log_path = audit_path.clone();
            let anchors = Arc::new(InMemoryTipAnchorStore::new());
            let mut writer = AuditWriter::open(
                audit_path.clone(),
                Some(KeyedAuditAccess::new(
                    zeroize::Zeroizing::new([0x71; 32]),
                    Arc::clone(&anchors) as Arc<dyn TipAnchorStore>,
                )),
            )
            .unwrap();
            if behind {
                anchors.fail_next_writes(3);
            }
            writer
                .write_entry(AuditEntry::new_tool_invocation(NewToolInvocation::new(
                    "stellar_pay_commit",
                    "stellar:testnet",
                    vec![],
                    PolicyDecision::RequireApproval,
                    "seed",
                )))
                .unwrap();
            if !behind {
                std::fs::write(&audit_path, b"").unwrap();
            }
            let expected_log_bytes = std::fs::read(&audit_path).unwrap();
            let audit = Arc::new(Mutex::new(writer));
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let receipts = ReceiptStore::open_at(dir.path(), "intent").unwrap();
            let window = PersistedWindowStore::at_path(dir.path().join("intent.window"));
            let approvals_dir = dir.path().join("approvals");
            let approval_path = approvals_dir.join("intent.toml");
            let approval_entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"exposed-anchor-envelope",
                format!("{}", stellar_strkey::ed25519::PublicKey([0x41; 32])),
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                "1000".to_owned(),
                600_000,
            )
            .unwrap();
            let nonce = approval_entry.approval_nonce.clone();
            {
                let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                let created = approval_entry.created_at_unix_ms;
                inbox.insert(approval_entry, created).unwrap();
            }
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let entries = if bound {
                plan.legs().to_vec()
            } else {
                vec![WindowEntry::new(
                    StateKey::new("intent", 1, "native", 86_400),
                    now,
                    10,
                    WindowLimit::Amount {
                        asset: "native".to_owned(),
                        window: "1d".to_owned(),
                        max_stroops: 1_000,
                    },
                )]
            };
            let sizing =
                CheckedSizing::for_test(SizingBasis::MeasuredValue, entries.clone()).unwrap();
            let recorder = WalletSubmissionRecorder::new(
                &profile,
                "intent",
                "stellar_pay_commit",
                Some("stellar:testnet".to_owned()),
                PolicyDecision::RequireApproval,
                vec![],
                entries,
                receipts.clone(),
                window.clone(),
                Some(audit),
                None,
                "request",
                now,
            )
            .with_signing_sizing(sizing)
            .with_approval(Some(ApprovalTombstone {
                store_dir: approvals_dir,
                profile_name: "intent".to_owned(),
                approval_nonce: nonce.clone(),
            }));
            let exposure = if bound {
                recorder.admit_signed_intent(&plan).await.unwrap().expose()
            } else {
                crate::IntentProof::new(None, plan).expose()
            };
            assert_eq!(exposure.intent_id().is_some(), bound);
            let facts =
                crate::BindFacts::from_envelope(&envelope, Caip2::Testnet.network_passphrase())
                    .unwrap();
            let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
                envelope_hash: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source,
                sequence,
                max_time: 0,
                submission_ledger: 123,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };
            let err = recorder
                .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
                .await
                .unwrap_err();
            if behind {
                assert_eq!(err.code(), "submission.record_unavailable", "bound={bound}");
                assert!(
                    err.message().contains(BEFORE_ROW_CONTEXT),
                    "behind anchor refuses before row: {err:?}"
                );
            } else {
                assert_eq!(err.code(), "audit.tip_anchor_mismatch", "bound={bound}");
            }
            let receipt = receipts.get(&intent.envelope_hash).unwrap().unwrap();
            assert_eq!(receipt.status, ReceiptStatus::Pending);
            assert!(receipt.submitted, "bound={bound}");
            assert!(receipt.approval_consumed, "bound={bound}");
            assert!(
                window
                    .pending_reservations(&profile)
                    .unwrap()
                    .iter()
                    .any(|r| r.id == intent.envelope_hash),
                "bound={bound}"
            );
            if bound {
                let intents = window.signed_intents("intent", &profile).unwrap();
                assert_eq!(intents.len(), 1);
                assert_eq!(intents[0].status, "authorization exposed, submission bound");
            }
            assert_eq!(std::fs::read(&audit_path).unwrap(), expected_log_bytes);
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(
                matches!(
                    &inbox.get(&nonce).unwrap().kind,
                    ApprovalKind::Consumed {
                        tx_hash,
                        outcome: ConsumedOutcome::Unknown,
                        ..
                    } if tx_hash == &intent.tx_hash
                ),
                "bound={bound}"
            );
        }

        // 2. Receipt claim failure (WriterLocked, corrupt receipt file, and DuplicateSequence) retains
        // reservation, writes pending row when not duplicate, and consumes/completes approval, with and without intent_id.
        for (bound, duplicate, deferred, corrupt) in [
            (true, false, false, false),
            (false, false, false, false),
            (false, false, true, false),
            (false, false, false, true),
            (true, true, false, false),
            (false, true, false, false),
        ] {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let mut profile = Profile::builder_testnet_named(
                "intent",
                "claim-owner",
                "account",
                "claim-nonce",
                "account",
            )
            .build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            let audit = Arc::new(Mutex::new(
                AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
            ));
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let receipts = ReceiptStore::open_at(dir.path(), "intent").unwrap();
            let window = PersistedWindowStore::at_path(dir.path().join("intent.window"));
            let approvals_dir = dir.path().join("approvals");
            let approval_path = approvals_dir.join("intent.toml");
            let approval_entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"exposed-claim-envelope",
                format!("{}", stellar_strkey::ed25519::PublicKey([0x42; 32])),
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                "1000".to_owned(),
                600_000,
            )
            .unwrap();
            let nonce = approval_entry.approval_nonce.clone();
            {
                let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                let created = approval_entry.created_at_unix_ms;
                inbox.insert(approval_entry, created).unwrap();
            }
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let entries = if bound {
                plan.legs().to_vec()
            } else {
                vec![WindowEntry::new(
                    StateKey::new("intent", 1, "native", 86_400),
                    now,
                    10,
                    WindowLimit::Amount {
                        asset: "native".to_owned(),
                        window: "1d".to_owned(),
                        max_stroops: 1_000,
                    },
                )]
            };
            let sizing =
                CheckedSizing::for_test(SizingBasis::MeasuredValue, entries.clone()).unwrap();
            let recorder = WalletSubmissionRecorder::new(
                &profile,
                "intent",
                "stellar_pay_commit",
                Some("stellar:testnet".to_owned()),
                PolicyDecision::RequireApproval,
                vec![],
                entries,
                receipts.clone(),
                window.clone(),
                Some(Arc::clone(&audit)),
                None,
                "request",
                now,
            )
            .with_signing_sizing(sizing)
            .with_approval(Some(ApprovalTombstone {
                store_dir: approvals_dir,
                profile_name: "intent".to_owned(),
                approval_nonce: nonce.clone(),
            }))
            .with_deferred_approval(deferred);
            let exposure = if bound {
                recorder.admit_signed_intent(&plan).await.unwrap().expose()
            } else {
                crate::IntentProof::new(None, plan).expose()
            };
            let facts =
                crate::BindFacts::from_envelope(&envelope, Caip2::Testnet.network_passphrase())
                    .unwrap();
            let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
                envelope_hash: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source: source.clone(),
                sequence,
                max_time: 0,
                submission_ledger: 123,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };
            let held_receipt_lock = if duplicate {
                receipts
                    .begin_submission_with_approval(
                        stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                        &"e".repeat(64),
                        &"f".repeat(64),
                        &source,
                        sequence,
                        0,
                        120,
                        None,
                    )
                    .unwrap();
                None
            } else if corrupt {
                std::fs::write(receipts.file_path().unwrap(), b"not valid toml = [").unwrap();
                None
            } else {
                let held = std::fs::OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .open(receipts.lock_file_path().unwrap())
                    .unwrap();
                held.try_lock().unwrap();
                Some(held)
            };
            let err = recorder
                .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
                .await
                .unwrap_err();
            drop(held_receipt_lock);
            let expected_code = if duplicate {
                "submission.tx_already_submitted"
            } else {
                "submission.record_unavailable"
            };
            assert_eq!(
                err.code(),
                expected_code,
                "bound={bound}, duplicate={duplicate}"
            );
            assert!(
                window
                    .pending_reservations(&profile)
                    .unwrap()
                    .iter()
                    .any(|r| r.id == intent.envelope_hash),
                "bound={bound}, duplicate={duplicate}"
            );
            if bound {
                let intents = window.signed_intents("intent", &profile).unwrap();
                assert_eq!(intents.len(), 1);
                assert_eq!(intents[0].status, "authorization exposed, submission bound");
            }
            let settlement =
                try_value_action_settlement(&audit.lock().unwrap(), &intent.envelope_hash).unwrap();
            if duplicate {
                assert!(matches!(settlement, ValueActionSettlement::OwedWithoutLegs));
            } else {
                assert!(matches!(settlement, ValueActionSettlement::Owed(_)));
            }
            if deferred {
                recorder.complete_owed_approval();
            }
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(
                matches!(
                    &inbox.get(&nonce).unwrap().kind,
                    ApprovalKind::Consumed {
                        tx_hash,
                        outcome: ConsumedOutcome::Unknown,
                        ..
                    } if tx_hash == &intent.tx_hash
                ),
                "bound={bound}, duplicate={duplicate}, deferred={deferred}"
            );
        }

        // 3. Pending-row append failure after the anchor check retains receipt,
        // reservation (linked when bound), and consumes approval.
        for bound in [true, false] {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let mut profile = Profile::builder_testnet_named(
                "intent",
                "append-owner",
                "account",
                "append-nonce",
                "account",
            )
            .build();
            let audit_path = dir.path().join("audit.jsonl");
            profile.audit_log_path = audit_path.clone();
            let anchors = Arc::new(InMemoryTipAnchorStore::new());
            let writer = AuditWriter::open(
                audit_path.clone(),
                Some(KeyedAuditAccess::new(
                    zeroize::Zeroizing::new([0x72; 32]),
                    Arc::clone(&anchors) as Arc<dyn TipAnchorStore>,
                )),
            )
            .unwrap();
            let outbox = stellar_agent_core::audit_log::outbox::AuditOutbox::for_log(
                &audit_path,
                Arc::clone(&anchors) as Arc<dyn TipAnchorStore>,
            );
            std::fs::write(outbox.path(), b"not an audit entry\n").unwrap();
            let audit = Arc::new(Mutex::new(writer));
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let receipts = ReceiptStore::open_at(dir.path(), "intent").unwrap();
            let window = PersistedWindowStore::at_path(dir.path().join("intent.window"));
            let approvals_dir = dir.path().join("approvals");
            let approval_path = approvals_dir.join("intent.toml");
            let approval_entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"exposed-append-envelope",
                format!("{}", stellar_strkey::ed25519::PublicKey([0x43; 32])),
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                "1000".to_owned(),
                600_000,
            )
            .unwrap();
            let nonce = approval_entry.approval_nonce.clone();
            {
                let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                let created = approval_entry.created_at_unix_ms;
                inbox.insert(approval_entry, created).unwrap();
            }
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let entries = if bound {
                plan.legs().to_vec()
            } else {
                vec![WindowEntry::new(
                    StateKey::new("intent", 1, "native", 86_400),
                    now,
                    10,
                    WindowLimit::Amount {
                        asset: "native".to_owned(),
                        window: "1d".to_owned(),
                        max_stroops: 1_000,
                    },
                )]
            };
            let sizing =
                CheckedSizing::for_test(SizingBasis::MeasuredValue, entries.clone()).unwrap();
            let recorder = WalletSubmissionRecorder::new(
                &profile,
                "intent",
                "stellar_pay_commit",
                Some("stellar:testnet".to_owned()),
                PolicyDecision::RequireApproval,
                vec![],
                entries,
                receipts.clone(),
                window.clone(),
                Some(audit),
                None,
                "request",
                now,
            )
            .with_signing_sizing(sizing)
            .with_approval(Some(ApprovalTombstone {
                store_dir: approvals_dir,
                profile_name: "intent".to_owned(),
                approval_nonce: nonce.clone(),
            }));
            let exposure = if bound {
                recorder.admit_signed_intent(&plan).await.unwrap().expose()
            } else {
                crate::IntentProof::new(None, plan).expose()
            };
            let facts =
                crate::BindFacts::from_envelope(&envelope, Caip2::Testnet.network_passphrase())
                    .unwrap();
            let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
                envelope_hash: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source,
                sequence,
                max_time: 0,
                submission_ledger: 123,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };
            let err = recorder
                .pre_send_bound(&intent, &crate::IntentBinding::new(&exposure, &envelope))
                .await
                .unwrap_err();
            assert_eq!(err.code(), "submission.record_unavailable", "bound={bound}");
            let receipt = receipts.get(&intent.envelope_hash).unwrap().unwrap();
            assert_eq!(receipt.status, ReceiptStatus::Pending);
            assert!(receipt.submitted, "bound={bound}");
            assert!(receipt.approval_consumed, "bound={bound}");
            assert!(
                window
                    .pending_reservations(&profile)
                    .unwrap()
                    .iter()
                    .any(|r| r.id == intent.envelope_hash),
                "bound={bound}"
            );
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(
                matches!(
                    &inbox.get(&nonce).unwrap().kind,
                    ApprovalKind::Consumed {
                        tx_hash,
                        outcome: ConsumedOutcome::Unknown,
                        ..
                    } if tx_hash == &intent.tx_hash
                ),
                "bound={bound}"
            );
        }
    }

    /// Runs the in-lock duplicate backstop: a first submission reserves the
    /// bytes, its receipt is lost, and a resend of the same bytes skips the
    /// window pre-check. `before_resend` runs between the receipt loss and
    /// the resend. Returns the resend's refusal, after asserting what both
    /// the plain and the anchor-outage cases leave behind: no receipt, one
    /// reservation, two open pending rows, and the original settlement owed.
    #[cfg(all(feature = "test-helpers", feature = "test-hooks"))]
    async fn assert_duplicate_backstop_keeps_the_pending_row_open(
        access: Option<stellar_agent_core::audit_log::tip_anchor::KeyedAuditAccess>,
        before_resend: impl FnOnce(),
    ) -> WalletError {
        use stellar_agent_core::audit_log::reader::{
            ValueActionSettlement, try_value_action_settlement,
        };
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };

        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut profile = Profile::builder_testnet("backstop", "s", "n", "a").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let keyed = access.is_some();
        let audit = Arc::new(Mutex::new(
            AuditWriter::open(profile.audit_log_path.clone(), access).unwrap(),
        ));
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let receipts = ReceiptStore::open_at(dir.path(), "backstop").unwrap();
        let window = PersistedWindowStore::at_path(dir.path().join("backstop.window"));
        let recorder = WalletSubmissionRecorder::new(
            &profile,
            "backstop",
            "stellar_pay_commit",
            Some("stellar:testnet".to_owned()),
            PolicyDecision::Allow,
            vec![],
            vec![WindowEntry::new(
                StateKey::new("backstop", 1, "native", 86_400),
                now,
                10,
                WindowLimit::Amount {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000,
                },
            )],
            receipts.clone(),
            window.clone(),
            Some(audit.clone()),
            None,
            "request",
            now,
        );
        let intent = SubmissionIntent {
            chain_scope: crate::policy_state::ChainScope::for_chain(
                stellar_agent_core::profile::caip2::Caip2::Testnet,
            ),
            envelope_hash: "7a".repeat(32),
            tx_hash: "8b".repeat(32),
            source: format!("{}", stellar_strkey::ed25519::PublicKey([7; 32])),
            sequence: 7,
            max_time: 0,
            submission_ledger: 123,
            submission_anchor: None,
            send_by_ms: None,
            destinations: PaymentDestinations::None,
        };
        recorder.pre_send(&intent).await.unwrap();
        std::fs::remove_file(receipts.file_path().unwrap()).unwrap();
        before_resend();
        SKIP_WINDOW_PRECHECK.store(true, std::sync::atomic::Ordering::Release);
        let refused = recorder.pre_send(&intent).await;
        SKIP_WINDOW_PRECHECK.store(false, std::sync::atomic::Ordering::Release);
        let refused = refused.unwrap_err();
        assert_eq!(refused.code(), "submission.tx_already_submitted");
        assert!(receipts.get(&intent.envelope_hash).unwrap().is_none());
        assert_eq!(window.pending_reservations(&profile).unwrap().len(), 1);
        drop(recorder);
        assert!(matches!(
            try_value_action_settlement(&audit.lock().unwrap(), &intent.envelope_hash).unwrap(),
            ValueActionSettlement::Owed(_)
        ));
        drop(audit);
        let mut rows: Vec<serde_json::Value> = std::fs::read_to_string(&profile.audit_log_path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        if keyed {
            // A keyed writer opens the log with its entry-tag boundary row.
            assert_eq!(rows.remove(0)["kind"], "audit_entry_tags_started");
        }
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(rows.iter().all(|row| row["kind"] == "value_action_pending"));
        refused
    }

    /// The in-lock duplicate refusal keeps the original settlement owed.
    #[cfg(all(feature = "test-helpers", feature = "test-hooks"))]
    #[tokio::test]
    #[serial_test::serial]
    async fn duplicate_backstop_keeps_the_pending_row_open() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert_duplicate_backstop_keeps_the_pending_row_open(None, || {}).await;
    }

    /// A resend whose pending row the tip anchor does not cover and whose
    /// reservation write meets the original's reservation is refused as the
    /// duplicate it is, and its row stays open: the anchor refusal closes a
    /// row only once the reservation step found no other record of the bytes.
    #[cfg(all(feature = "test-helpers", feature = "test-hooks"))]
    #[tokio::test]
    #[serial_test::serial]
    async fn an_uncovered_duplicate_keeps_the_pending_row_open() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::tip_anchor::{
            InMemoryTipAnchorStore, KeyedAuditAccess, TipAnchorStore,
        };

        let store = Arc::new(InMemoryTipAnchorStore::new());
        let access = KeyedAuditAccess::new(
            zeroize::Zeroizing::new([0x5c; 32]),
            Arc::clone(&store) as Arc<dyn TipAnchorStore>,
        );
        // The resend's pending-row anchor write and its immediate retry fail,
        // and so does the retry under the guard right after the row.
        let refused = assert_duplicate_backstop_keeps_the_pending_row_open(Some(access), || {
            store.fail_next_writes(3);
        })
        .await;
        assert!(
            !refused.message().contains("audit.tip_anchor_unavailable"),
            "the duplicate refusal is reported, not the anchor refusal: {refused:?}"
        );
        assert_eq!(
            store.writes().len(),
            2,
            "only the boundary row and the original row were anchored"
        );
    }

    /// Verified tip facts with a distinct value in every field.
    fn verified_tip(anchor_covers_tip: bool) -> VerifiedTipFacts {
        VerifiedTipFacts {
            segment_start_hash: [1; 32],
            entry_count: 7,
            tip_hash: [2; 32],
            log_path_sha256: [3; 32],
            anchor_covers_tip,
            entry_tags_in_force: true,
        }
    }

    /// A covered tip yields its segment, its log path digest, and its entry
    /// count as the anchored count.
    #[test]
    fn a_covered_tip_yields_its_audit_facts() {
        assert_eq!(
            covered_audit_facts(verified_tip(true)),
            Some(AuditFacts {
                segment: [1; 32],
                log_path_digest: [3; 32],
                anchored_count: 7,
            })
        );
    }

    /// A tip the anchor does not cover after the writer's repair and drain
    /// yields no facts, so the consumption is refused before it is entered.
    #[test]
    fn a_tip_the_anchor_does_not_cover_yields_no_audit_facts() {
        assert_eq!(covered_audit_facts(verified_tip(false)), None);
    }

    // ── The authorized branch ─────────────────────────────────────────────────

    #[cfg(feature = "mainnet-write")]
    mod authorized {
        #![allow(clippy::panic, reason = "unit tests; a failed match is a failed test")]

        use crate::MainnetSubmitGrant;
        use serial_test::serial;
        use stellar_agent_core::audit_log::AuditOutbox;
        use stellar_agent_core::audit_log::reader::{
            ValueActionSettlement, try_value_action_settlement,
        };
        use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;

        use super::*;
        use crate::checked::AuthorizationId;
        use crate::checked::authorization::MainnetTxSignAuthorization;
        use crate::checked::fixtures::{self, LedgerFixture, keyed_writer, tip_facts};
        use crate::policy_state::DomainBinding;

        const NOW: u64 = 1_800_000_000_000;

        /// A signed mainnet envelope, the binding of its unsigned form, and
        /// its submission intent.
        struct Submission {
            binding: DomainBinding,
            intent: SubmissionIntent,
        }

        fn submission() -> Submission {
            let max_time = NOW / 1000 + 120;
            let unsigned = SignedTestEnvelope::builder(fixtures::SIGNER_SEED)
                .network_passphrase(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
                .time_bounds(0, max_time)
                .sequence(fixtures::SEQUENCE)
                .unsigned()
                .build();
            let signed = SignedTestEnvelope::builder(fixtures::SIGNER_SEED)
                .network_passphrase(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
                .time_bounds(0, max_time)
                .sequence(fixtures::SEQUENCE)
                .build();
            Submission {
                binding: fixtures::tx_binding(unsigned.envelope_xdr(), unsigned.tx_hash_hex()),
                intent: fixtures::intent(&signed),
            }
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn submission_fixture_uses_explicit_deadline_without_ambient_clock() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let clock_error = crate::clock::set_clock_error_for_test();
            let sub = submission();
            drop(clock_error);
            let expected_max_time = NOW / 1000 + 120;
            assert_eq!(sub.intent.max_time, expected_max_time);
            let DomainBinding::Transaction { tx_hash, .. } = &sub.binding else {
                panic!("expected transaction binding");
            };
            assert_eq!(
                stellar_agent_core::hex::encode(tx_hash),
                sub.intent.tx_hash,
                "unsigned binding and signed intent must share the exact same time bounds"
            );
            let fx = LedgerFixture::new("explicit-deadline-outcome", NOW);
            let holds = holds(&fx, 100);
            let (attempt, authorization) =
                fx.linked_attempt(sub.binding.clone(), &holds, "explicit-1");
            let id = authorization.id();
            let recorder = fx
                .recorder(holds, Some(Arc::clone(&fx.writer)))
                .with_operation(Some(attempt));
            recorder
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                .await
                .unwrap();
            recorder
                .outcome(
                    &sub.intent,
                    &SubmissionOutcome::NotSent {
                        code: "submission.tx_rejected".to_owned(),
                        error: "rejected before send".to_owned(),
                    },
                )
                .await;
            assert_eq!(
                fx.operation_record(attempt)["state"],
                "sent_outcome_unknown"
            );
            assert!(fx.authorization_record(id).get("native_release").is_none());
        }

        /// A rebuilt envelope with the same source and sequence and a different amount.
        fn rebuilt_submission() -> Submission {
            let unsigned = SignedTestEnvelope::builder(fixtures::SIGNER_SEED)
                .network_passphrase(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
                .sequence(fixtures::SEQUENCE)
                .amount_stroops(200)
                .unsigned()
                .build();
            let signed = SignedTestEnvelope::builder(fixtures::SIGNER_SEED)
                .network_passphrase(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
                .sequence(fixtures::SEQUENCE)
                .amount_stroops(200)
                .build();
            Submission {
                binding: fixtures::tx_binding(unsigned.envelope_xdr(), unsigned.tx_hash_hex()),
                intent: fixtures::intent(&signed),
            }
        }

        fn holds(
            fx: &LedgerFixture,
            amount: i128,
        ) -> Vec<stellar_agent_core::policy::v1::criteria::state_store::WindowEntry> {
            vec![fixtures::hold(&fx.name, fx.now, amount)]
        }

        /// A distinct-sequence envelope from the same source, for independent-pair controls.
        fn distinct_sequence_submission(sequence: i64) -> Submission {
            let unsigned = SignedTestEnvelope::builder(fixtures::SIGNER_SEED)
                .network_passphrase(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
                .sequence(sequence)
                .amount_stroops(200)
                .unsigned()
                .build();
            let signed = SignedTestEnvelope::builder(fixtures::SIGNER_SEED)
                .network_passphrase(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
                .sequence(sequence)
                .amount_stroops(200)
                .build();
            let mut binding = fixtures::tx_binding(unsigned.envelope_xdr(), unsigned.tx_hash_hex());
            if let DomainBinding::Transaction {
                sequence: bound_seq,
                ..
            } = &mut binding
            {
                *bound_seq = sequence;
            }
            Submission {
                binding,
                intent: fixtures::intent(&signed),
            }
        }

        /// Asserts that attempting to mint a second grant at the same unresolved pair
        /// refuses at mint with `DuplicateSequence` naming `blocking_tx_hash`.
        fn assert_mint_duplicate_sequence(
            fx: &LedgerFixture,
            candidate: &Submission,
            holds: &[stellar_agent_core::policy::v1::criteria::state_store::WindowEntry],
            blocking_tx_hash: &str,
        ) {
            let err = fx
                .try_mint(candidate.binding.clone(), holds, None, "dup-mint")
                .expect_err("same unresolved pair must refuse at mint");
            let expected = stellar_agent_core::hex::decode_hex32(blocking_tx_hash).unwrap();
            assert!(
                matches!(err, WindowStoreError::DuplicateSequence { tx_hash } if tx_hash == expected),
                "expected DuplicateSequence({blocking_tx_hash}), got {err:?}"
            );
            let mapped: WalletError = crate::checked::CheckedAuthorizationError::from_store(&err)
                .unwrap()
                .into();
            assert_eq!(mapped.code(), "submission.tx_already_submitted");
            assert!(
                matches!(mapped, WalletError::Submission(SubmissionError::TxAlreadySubmitted { hash }) if hash == blocking_tx_hash)
            );
        }

        /// Mints a transaction grant over `submission` with the supplied `holds`.
        ///
        /// The `nonce` label is forwarded only as the fixture's unused label
        /// argument and binds no approval evidence.
        fn grant(
            fx: &LedgerFixture,
            submission: &Submission,
            holds: &[stellar_agent_core::policy::v1::criteria::state_store::WindowEntry],
            nonce: &str,
        ) -> (AuthorizationId, MainnetTxSignAuthorization) {
            let authorization = fx.mint(submission.binding.clone(), holds, None, nonce);
            (authorization.id(), authorization)
        }

        /// The recorder built from `authorization` over the fixture's stores.
        fn authorized_recorder<'a>(
            fx: &'a LedgerFixture,
            authorization: &MainnetTxSignAuthorization,
        ) -> WalletSubmissionRecorder<'a> {
            WalletSubmissionRecorder::new_authorized(
                &fx.profile,
                fx.name.clone(),
                "stellar_pay_commit",
                Some("stellar:mainnet".into()),
                PolicyDecision::Allow,
                vec![],
                authorization,
                fx.receipts.clone(),
                fx.window.clone(),
                Some(Arc::clone(&fx.writer)),
                None,
                "request",
                NOW,
            )
        }

        fn refused(
            result: Result<AuthorizationConsumed, AuthorizedPathError>,
        ) -> CheckedPrecondition {
            match result {
                Err(AuthorizedPathError::Refused(precondition)) => precondition,
                other => panic!("expected a refusal, got {other:?}"),
            }
        }

        fn wallet_refusal(
            result: Result<AuthorizationConsumed, AuthorizedPathError>,
        ) -> WalletError {
            match result {
                Err(AuthorizedPathError::Wallet(error)) => error,
                other => panic!("expected a wallet error, got {other:?}"),
            }
        }

        fn receipt(
            fx: &LedgerFixture,
            intent: &SubmissionIntent,
        ) -> Option<stellar_agent_core::profile::receipt::SubmissionReceipt> {
            fx.receipts.get(&intent.envelope_hash).unwrap()
        }

        fn reservations(fx: &LedgerFixture) -> usize {
            fx.window.pending_reservations(&fx.profile).unwrap().len()
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn primary_success_observation_retains_pending_receipt() {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let fx = LedgerFixture::new("primary-observation-pending", NOW);
            let sub = submission();
            let held = holds(&fx, 100);
            let (attempt, authorization) = fx.linked_attempt(sub.binding.clone(), &held, "order-1");
            let id = authorization.id();
            let recorder = fx
                .recorder(held, Some(Arc::clone(&fx.writer)))
                .with_operation(Some(attempt));
            recorder
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                .await
                .unwrap();
            for ledger in [1005, 0, 1005] {
                recorder
                    .outcome(
                        &sub.intent,
                        &SubmissionOutcome::Success {
                            ledger: Some(ledger),
                            created_at: None,
                        },
                    )
                    .await;
                let receipt = receipt(&fx, &sub.intent).unwrap();
                assert_eq!(
                    receipt.status,
                    ReceiptStatus::Pending,
                    "primary observation must leave the receipt unresolved"
                );
                assert_eq!(receipt.ledger, None);
                assert!(receipt.submitted);
                let operation = fx.operation_record(attempt);
                assert_eq!(operation["state"], "sent_outcome_unknown");
                assert!(operation["attempts"][0]["decision"].is_null());
                assert!(fx.authorization_record(id).get("native_release").is_none());
            }
            // A delayed repeated primary SUCCESS callback must never overwrite
            // an already-checked receipt outcome or clear its decision ID.
            for checked_status in [
                ReceiptStatus::Success,
                ReceiptStatus::Failed {
                    code: "ledger.op_failed".to_owned(),
                },
            ] {
                let checked = stellar_agent_core::profile::receipt::CheckedReceiptProjection::new(
                    sub.intent.envelope_hash.clone(),
                    sub.intent.tx_hash.clone(),
                    sub.intent.source.clone(),
                    sub.intent.sequence,
                    sub.intent.max_time,
                    sub.intent.submission_ledger,
                    checked_status.clone(),
                    Some(1012),
                    None,
                    "checked-decision-01".to_owned(),
                );
                fx.receipts.replace_checked(&checked).unwrap();
                recorder
                    .outcome(
                        &sub.intent,
                        &SubmissionOutcome::Success {
                            ledger: Some(9999),
                            created_at: None,
                        },
                    )
                    .await;
                let after = receipt(&fx, &sub.intent).unwrap();
                assert_eq!(after.status, checked_status);
                assert_eq!(after.ledger, Some(1012));
                assert_eq!(
                    after.settlement_decision_id.as_deref(),
                    Some("checked-decision-01")
                );
            }
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn unsupported_recorder_refuses_without_consuming_the_grant() {
            struct Unsupported;
            #[async_trait::async_trait]
            impl SubmissionRecorder for Unsupported {
                async fn pre_send(&self, _: &SubmissionIntent) -> Result<(), WalletError> {
                    Ok(())
                }

                async fn outcome(&self, _: &SubmissionIntent, _: &SubmissionOutcome) {}
            }
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let fx = LedgerFixture::new("unsupported-recorder", NOW);
            let sub = submission();
            let (id, authorization) = grant(&fx, &sub, &holds(&fx, 100), "unsupported");
            let error = Unsupported
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                .await
                .unwrap_err();
            assert_eq!(error.code(), "network.protected_authorization_refused");
            assert!(fx.is_open(id));
            assert!(receipt(&fx, &sub.intent).is_none());
            assert_eq!(reservations(&fx), 0);
            assert!(fx.audit_kinds().is_empty());
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn authorized_contract_submission_binds_before_projection() {
            use stellar_agent_core::profile::caip2::Caip2;
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let fx = LedgerFixture::new("contract-authorized", NOW);
            let (payment, _, intent) = contract_submission(Caip2::Mainnet);
            let sub = Submission {
                binding: DomainBinding::Transaction {
                    unsigned_envelope_sha256: decode_intent_hash(&intent.envelope_hash).unwrap(),
                    tx_hash: decode_intent_hash(&intent.tx_hash).unwrap(),
                    source: intent.source.clone(),
                    sequence: intent.sequence,
                    max_time: None,
                },
                intent,
            };
            let holds = holds(&fx, 100);
            let (id, authorization) = grant(&fx, &sub, &holds, "contract-wrong");
            let recorder = fx
                .recorder(holds.clone(), Some(Arc::clone(&fx.writer)))
                .with_sac_payment(payment.clone());
            let mut wrong = sub.intent.clone();
            wrong.tx_hash = "00".repeat(32);
            assert_eq!(
                recorder
                    .pre_send_authorized(&wrong, MainnetSubmitGrant::Tx(authorization).into())
                    .await
                    .unwrap_err()
                    .code(),
                "validation.contract_payment_invalid"
            );
            assert!(fx.is_open(id));
            assert!(receipt(&fx, &wrong).is_none());
            assert_eq!(reservations(&fx), 0);
            assert!(fx.audit_kinds().is_empty());
            let fx = LedgerFixture::new("contract-matching", NOW);
            let holds = vec![fixtures::hold(&fx.name, fx.now, 100)];
            let recorder = fx
                .recorder(holds.clone(), Some(Arc::clone(&fx.writer)))
                .with_sac_payment(payment.clone());
            let (id, authorization) = grant(&fx, &sub, &holds, "contract-matching");
            let proof = recorder
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                .await
                .unwrap();
            assert_eq!(proof.authorization_id(), id);
            assert!(!fx.is_open(id));
            let expected = PaymentDestinations::from_sac_payment(&payment);
            assert_eq!(receipt(&fx, &sub.intent).unwrap().destinations, expected);
            assert_eq!(
                fx.window.pending_reservations(&fx.profile).unwrap()[0].destinations,
                expected
            );
        }

        /// A grant is consumed with the submission: the record is used, its
        /// holds are the submission's pending records, the pending row is
        /// written, the receipt is claimed and marked submitted, and the proof
        /// names the envelope, its content, and the authorization.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_grant_is_consumed_with_the_submission() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume", NOW);
            let sub = submission();
            let holds = holds(&fx, 100);
            let (id, authorization) = grant(&fx, &sub, &holds, "approval-1");
            assert!(fx.is_open(id));
            let recorder = fx.recorder(holds, Some(Arc::clone(&fx.writer)));

            let proof = recorder
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                .await
                .expect("a valid grant is consumed");

            let envelope_hash = decode_intent_hash(&sub.intent.envelope_hash).unwrap();
            let tx_hash = decode_intent_hash(&sub.intent.tx_hash).unwrap();
            assert_eq!(*proof.envelope_hash(), envelope_hash);
            assert_eq!(
                *proof.content_digest(),
                crate::checked::digest::content_digest(AuthorizationDomain::Transaction, &tx_hash)
            );
            assert_eq!(proof.authorization_id(), id);
            assert!(!fx.is_open(id), "the record is used");
            assert!(
                fx.window
                    .holds_reservation(&fx.profile, &sub.intent.envelope_hash)
                    .unwrap(),
                "the holds are the submission's pending records"
            );
            assert_eq!(reservations(&fx), 1);
            assert_eq!(fx.audit_kinds(), ["value_action_pending"]);
            assert!(
                receipt(&fx, &sub.intent)
                    .expect("the receipt is claimed")
                    .submitted
            );
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_mainnet_consumption_carries_destinations() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for cut in [0, 3] {
                let fx = LedgerFixture::new("destination-consumption", NOW);
                let mut sub = submission();
                sub.intent.destinations =
                    crate::submit::destination_tests::destination_provenance();
                sub.intent.max_time = NOW / 1000 + 60;
                let holds = holds(&fx, 100);
                let (id, authorization) = grant(&fx, &sub, &holds, "approval-destination");
                let recorder = fx.recorder(holds, Some(Arc::clone(&fx.writer)));
                DESTINATION_RECORD_CUT.set(cut);
                let result = recorder
                    .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                    .await;
                assert_eq!(result.is_ok(), cut == 0);
                assert_eq!(DESTINATION_RECORD_CUT.get(), 0);
                let stored = fx.authorization_record(id);
                assert_eq!(
                    stored["consumption"]["transaction"]["destinations"],
                    sub.intent.destinations.to_stored().unwrap()
                );
                let held = fx.window.pending_reservations(&fx.profile).unwrap();
                assert_eq!(held.len(), 1);
                assert_eq!(held[0].destinations, sub.intent.destinations);
                assert_eq!(
                    receipt(&fx, &sub.intent).unwrap().destinations,
                    sub.intent.destinations
                );
                std::fs::write(fx.receipts.file_path().unwrap(), b"{}").unwrap();
                let client = crate::client::StellarRpcClient::new(
                    crate::redact::rpc_error_fixtures::ENDPOINT,
                )
                .unwrap();
                let expired_at = NOW + 1_000_000_000;
                fx.clock.set(expired_at);
                fx.window
                    .reconcile_due(&fx.profile, &client, Some(&fx.receipts), expired_at, 1)
                    .await
                    .unwrap();
                assert_eq!(
                    receipt(&fx, &sub.intent).unwrap().destinations,
                    sub.intent.destinations
                );
                assert!(
                    !fx.window
                        .owed_accounting_expiries(&fx.profile)
                        .unwrap()
                        .unacknowledged
                        .is_empty()
                );
            }
        }

        /// Asserts that the attempt ended as `NotSent` with `code`, and that
        /// its authorization carries the `Always` release row of class
        /// `proved_unspent`.
        fn assert_not_sent(
            fx: &LedgerFixture,
            attempt: OperationAttempt,
            authorization: AuthorizationId,
            code: &str,
        ) {
            let record = fx.operation_record(attempt);
            assert_eq!(record["state"], "not_sent", "{record}");
            assert_eq!(record["attempts"][0]["outcome"], "not_sent", "{record}");
            assert_eq!(record["result"]["error_code"], code, "{record}");
            let auth = fx.authorization_record(authorization);
            assert_eq!(auth["native_release"]["class"], "proved_unspent", "{auth}");
            assert_eq!(auth["native_release"]["bound"], "always", "{auth}");
        }

        enum ContractPreSendEntry {
            Plain,
            Bound,
            Authorized,
        }

        async fn assert_contract_mismatch_ends_attempt(entry: ContractPreSendEntry) {
            use stellar_agent_core::profile::caip2::Caip2;

            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let fx = LedgerFixture::new("contract-mismatch-attempt", NOW);
            let (attempt, authorization) =
                fx.linked_attempt(submission().binding, &[], "contract-mismatch");
            let id = authorization.id();
            assert_eq!(fx.operation_record(attempt)["state"], "sending");
            let (payment, envelope, mut wrong) = contract_submission(Caip2::Mainnet);
            wrong.tx_hash = "00".repeat(32);
            let recorder = fx
                .recorder(vec![], Some(Arc::clone(&fx.writer)))
                .with_operation(Some(attempt))
                .with_sac_payment(payment);
            let error = match entry {
                ContractPreSendEntry::Plain => recorder.pre_send(&wrong).await.unwrap_err(),
                ContractPreSendEntry::Bound => {
                    let (plan, _) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
                    let exposure = crate::IntentProof::new(None, plan).expose();
                    recorder
                        .pre_send_bound(&wrong, &crate::IntentBinding::new(&exposure, &envelope))
                        .await
                        .unwrap_err()
                }
                ContractPreSendEntry::Authorized => {
                    let staged = crate::submission_flow::StageMarkedRecorder::new(recorder);
                    let error = staged
                        .pre_send_authorized(&wrong, MainnetSubmitGrant::Tx(authorization).into())
                        .await
                        .unwrap_err();
                    assert!(staged.pre_send_entered());
                    error
                }
            };
            assert_eq!(error.code(), "validation.contract_payment_invalid");
            assert_not_sent(&fx, attempt, id, "validation.contract_payment_invalid");
            assert!(receipt(&fx, &wrong).is_none());
            assert_eq!(reservations(&fx), 0);
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn contract_mismatch_in_pre_send_ends_attempt() {
            assert_contract_mismatch_ends_attempt(ContractPreSendEntry::Plain).await;
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn contract_mismatch_in_pre_send_bound_ends_attempt() {
            assert_contract_mismatch_ends_attempt(ContractPreSendEntry::Bound).await;
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn contract_mismatch_in_pre_send_authorized_ends_attempt() {
            assert_contract_mismatch_ends_attempt(ContractPreSendEntry::Authorized).await;
        }

        /// A signer refusal after the attempt began ends it as `NotSent` with
        /// the refusal's code, and the attempt's authorization gets its
        /// `Always` release row in the same commit. Once the pre-send hook
        /// was entered the stage-marked recorder leaves the end to the hook.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn sign_failure_records_not_sent_with_an_always_row() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("operation-sign-failure", NOW);
            let sub = submission();
            let (attempt, authorization) = fx.linked_attempt(sub.binding.clone(), &[], "order-1");
            assert_eq!(fx.operation_record(attempt)["state"], "sending");
            let staged = crate::submission_flow::StageMarkedRecorder::new(
                fx.recorder(vec![], Some(Arc::clone(&fx.writer)))
                    .with_operation(Some(attempt)),
            );

            staged.end_refused_attempt("auth.signer_unavailable");

            assert_not_sent(&fx, attempt, authorization.id(), "auth.signer_unavailable");
            assert!(
                fx.audit_kinds()
                    .iter()
                    .any(|kind| kind == "operation_transition"),
                "{:?}",
                fx.audit_kinds()
            );

            let fx = LedgerFixture::new("operation-sign-failure-entered", NOW);
            let (attempt, authorization) = fx.linked_attempt(sub.binding.clone(), &[], "order-2");
            let staged = crate::submission_flow::StageMarkedRecorder::new(
                fx.recorder(vec![], Some(Arc::clone(&fx.writer)))
                    .with_operation(Some(attempt)),
            );
            staged
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                .await
                .unwrap();
            let before = fx.operation_record(attempt);
            staged.end_refused_attempt("network.rpc_timeout");
            assert_eq!(fx.operation_record(attempt), before);
            assert_eq!(before["state"], "sending");
        }

        /// Passes an envelope no decoder reads to the authorized submission,
        /// which signs and sends nothing. Returns the refusal's code and the
        /// preconditions it logged.
        async fn submit_undecodable(
            context: &crate::MainnetWriteContext,
            recorder: WalletSubmissionRecorder<'_>,
            authorization: MainnetTxSignAuthorization,
        ) -> (&'static str, Vec<String>) {
            use crate::signing::test_doubles::{CountingSigner, refused_preconditions};
            let server = wiremock::MockServer::start().await;
            let signer = CountingSigner::new(fixtures::SIGNER_SEED);
            let (capture, _subscriber) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
            let request: crate::submission_flow::AuthorizedSubmissionRequest<'_, '_> =
                crate::submission_flow::AuthorizedSubmissionRequest {
                    context,
                    client: &crate::StellarRpcClient::new(&server.uri()).unwrap(),
                    oracle: None,
                    consumer: crate::checked::CheckedConsumer::CliPay,
                    timeout: std::time::Duration::from_secs(1),
                    unsigned_xdr: "not an envelope",
                    signer: &signer,
                    signer_kind: crate::SubmissionSignerKind::Keyring,
                    recorder: &crate::submission_flow::StageMarkedRecorder::new(recorder),
                    reconcile_with: "tx status",
                };
            let failure =
                crate::submission_flow::sign_and_submit_authorized(request, authorization, |_| {
                    crate::checked::resolve::InvalidationStage::SignRefused
                })
                .await
                .unwrap_err();
            assert!(!failure.signed);
            assert_eq!(signer.key_accesses(), 0);
            assert!(server.received_requests().await.unwrap().is_empty());
            (failure.error.code(), refused_preconditions(&capture))
        }

        /// The authorized submission refuses a recorder or a context with one
        /// fact of another submission before it decodes the envelope, and
        /// leaves the authorization open and its attempt sending. The honest
        /// facts reach the decoder.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn one_foreign_fact_refuses_before_signing_and_cleanup() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let sub = submission();
            // The last recorder names no authorization; its other facts fit.
            for (linked, named) in [(true, true), (false, true), (true, false)] {
                let fx = LedgerFixture::new("honest-facts", NOW);
                let (attempt, authorization) = if linked {
                    let (attempt, authorization) =
                        fx.linked_attempt(sub.binding.clone(), &holds(&fx, 100), "order-1");
                    (Some(attempt), authorization)
                } else {
                    (None, grant(&fx, &sub, &holds(&fx, 100), "order-1").1)
                };
                let id = authorization.id();
                let mut recorder = authorized_recorder(&fx, &authorization);
                if !named {
                    recorder.authorization = None;
                }
                assert_eq!(
                    submit_undecodable(&fx.context(), recorder, authorization).await,
                    ("protocol.xdr_codec_failed", vec![]),
                    "linked: {linked}, named: {named}"
                );
                assert_eq!(fx.authorization_record(id)["state"], "invalidated");
                if let Some(attempt) = attempt {
                    assert_not_sent(&fx, attempt, id, "protocol.xdr_codec_failed");
                }
            }

            for (fact, precondition) in [
                ("id", "binding_mismatch"),
                ("operation", "binding_mismatch"),
                ("operation without an id", "binding_mismatch"),
                ("attempt index", "binding_mismatch"),
                ("no attempt", "binding_mismatch"),
                ("unlinked authorization", "binding_mismatch"),
                ("store", "store_mismatch"),
                ("recorder profile name", "profile_mismatch"),
                ("context profile name", "profile_mismatch"),
                ("recorder protections", "profile_mismatch"),
                ("context protections", "profile_mismatch"),
            ] {
                // Each fixture installs a fresh keyring: the last one is live.
                let other = LedgerFixture::new("foreign-fact-other", NOW);
                let (other_attempt, other_authorization) =
                    other.linked_attempt(sub.binding.clone(), &[], "order-other");
                let fx = LedgerFixture::new("foreign-fact", NOW);
                let (attempt, mut authorization) =
                    fx.linked_attempt(sub.binding.clone(), &holds(&fx, 100), "order-1");
                let id = authorization.id();
                let mut testnet = fx.profile.clone();
                testnet.chain_id = stellar_agent_core::profile::caip2::Caip2::Testnet;
                let mut context = fx.context();
                let mut recorder = authorized_recorder(&fx, &authorization);
                match fact {
                    "id" => recorder.authorization = Some(other_authorization.id()),
                    "operation" => recorder.operation = Some(other_attempt),
                    "operation without an id" => {
                        recorder.authorization = None;
                        recorder.operation = Some(other_attempt);
                    }
                    "attempt index" => {
                        recorder.operation.as_mut().unwrap().attempt_index += 1;
                    }
                    "no attempt" => recorder.operation = None,
                    "unlinked authorization" => authorization.header.operation = None,
                    "store" => recorder.window = other.window.clone(),
                    "recorder profile name" => recorder.profile_name = other.name.clone(),
                    "context profile name" => context = other.context(),
                    "recorder protections" => recorder.profile = &testnet,
                    // A mainnet context always carries mainnet protections, so
                    // the claim profile and the recorder's move instead.
                    "context protections" => {
                        authorization.header.claim.profile = testnet.clone();
                        recorder.profile = &testnet;
                    }
                    _ => panic!("unknown fact {fact}"),
                }
                assert_eq!(
                    submit_undecodable(&context, recorder, authorization).await,
                    (
                        "network.protected_authorization_refused",
                        vec![precondition.to_owned()]
                    ),
                    "{fact}"
                );
                assert_eq!(fx.authorization_record(id)["state"], "open", "{fact}");
                assert_eq!(fx.operation_record(attempt)["state"], "sending", "{fact}");
            }
        }

        /// An authorization passed with the recorder of another operation,
        /// whose transaction is under way, neither ends that operation's
        /// attempt nor frees its spend.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_foreign_recorder_keeps_its_exposed_attempt_and_spend() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let sub = submission();
            // The signing entry, then the recorder's own hook.
            for signs in [true, false] {
                let fx_a = LedgerFixture::new("foreign-recorder-a", NOW);
                let (_, authorization_a) =
                    fx_a.linked_attempt(sub.binding.clone(), &holds(&fx_a, 100), "order-a");
                let context_a = fx_a.context();
                // The keyring of the last fixture is live: B's store is read below.
                let fx_b = LedgerFixture::new("foreign-recorder-b", NOW);
                let (attempt_b, authorization_b) =
                    fx_b.linked_attempt(sub.binding.clone(), &holds(&fx_b, 100), "order-b");
                let id_b = authorization_b.id();
                let [first, second] =
                    [(), ()].map(|()| authorized_recorder(&fx_b, &authorization_b));
                first
                    .pre_send_authorized(
                        &sub.intent,
                        MainnetSubmitGrant::Tx(authorization_b).into(),
                    )
                    .await
                    .unwrap();
                let exposed = fx_b.operation_record(attempt_b);
                assert_eq!(exposed["state"], "sending");
                assert!(!exposed["attempts"][0]["exposure"].is_null(), "{exposed}");

                let code = if signs {
                    submit_undecodable(&context_a, second, authorization_a)
                        .await
                        .0
                } else {
                    // A payment that does not fit the intent refuses after the grant.
                    second
                        .with_sac_payment(
                            contract_submission(stellar_agent_core::profile::caip2::Caip2::Mainnet)
                                .0,
                        )
                        .pre_send_authorized(
                            &sub.intent,
                            MainnetSubmitGrant::Tx(authorization_a).into(),
                        )
                        .await
                        .unwrap_err()
                        .code()
                };

                assert_eq!(fx_b.operation_record(attempt_b), exposed);
                assert_eq!(reservations(&fx_b), 1);
                assert!(fx_b.authorization_record(id_b)["native_release"].is_null());
                assert_eq!(code, "network.protected_authorization_refused");
            }
        }

        /// The recorder ends a refused attempt as `NotSent` through the
        /// stage-marked wrapper and ends a transport failure after send as
        /// `SentOutcomeUnknown` through the outcome callback.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn submission_recorder_drain_includes_unsent_cleanup() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let sub = submission();
            let fx = LedgerFixture::new("operation-drain-unsent", NOW);
            let (attempt, _) = fx.linked_attempt(sub.binding.clone(), &[], "order-1");
            let staged = crate::submission_flow::StageMarkedRecorder::new(
                fx.recorder(vec![], Some(Arc::clone(&fx.writer)))
                    .with_operation(Some(attempt)),
            );
            staged.end_refused_attempt("auth.signer_unavailable");
            let order_1 = crate::policy_state::BusinessId::parse("order-1").unwrap();
            let unsent = crate::policy_state::OperationStatus::new(&fx.window, &fx.profile)
                .view(&order_1)
                .unwrap()
                .unwrap();
            assert_eq!(unsent.operation_id, attempt.operation_id);
            assert_eq!(unsent.state, OperationState::NotSent);
            assert_eq!(unsent.attempts, attempt.attempt_index);

            let fx = LedgerFixture::new("operation-drain-sent", NOW);
            let (attempt, authorization) = fx.linked_attempt(sub.binding.clone(), &[], "order-2");
            let recorder = fx
                .recorder(vec![], Some(Arc::clone(&fx.writer)))
                .with_operation(Some(attempt));
            recorder
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                .await
                .unwrap();
            recorder
                .outcome(
                    &sub.intent,
                    &SubmissionOutcome::TransportAfterSend {
                        error: "connection reset".to_owned(),
                    },
                )
                .await;
            let order_2 = crate::policy_state::BusinessId::parse("order-2").unwrap();
            let unknown = crate::policy_state::OperationStatus::new(&fx.window, &fx.profile)
                .view(&order_2)
                .unwrap()
                .unwrap();
            assert_eq!(unknown.operation_id, attempt.operation_id);
            assert_eq!(unknown.state, OperationState::SentOutcomeUnknown);
            assert_eq!(unknown.attempts, attempt.attempt_index);
        }

        /// Consumption commits exposure even when the first send misses its deadline.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn outcome_maps_not_sent_and_every_other_arm() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let sub = submission();
            let tx_hash = sub.intent.tx_hash.clone();
            let arms = [
                (
                    "operation-outcome-not-sent",
                    SubmissionOutcome::NotSent {
                        code: "network.rpc_timeout".to_owned(),
                        error: "nothing was sent".to_owned(),
                    },
                ),
                (
                    "operation-outcome-success",
                    SubmissionOutcome::Success {
                        ledger: Some(1005),
                        created_at: None,
                    },
                ),
                (
                    "operation-outcome-failed",
                    SubmissionOutcome::OnChainFailed {
                        code: "submission.tx_failed".to_owned(),
                    },
                ),
                (
                    "operation-outcome-rejected",
                    SubmissionOutcome::Rejected {
                        code: "submission.tx_rejected".to_owned(),
                        error: "rejected".to_owned(),
                        sequence_unused: true,
                    },
                ),
                (
                    "operation-outcome-timeout",
                    SubmissionOutcome::Timeout {
                        tx_hash: tx_hash.clone(),
                    },
                ),
                (
                    "operation-outcome-transport",
                    SubmissionOutcome::TransportAfterSend {
                        error: "connection reset".to_owned(),
                    },
                ),
            ];
            for (label, outcome) in arms {
                let fx = LedgerFixture::new(label, NOW);
                let holds = holds(&fx, 100);
                let (attempt, authorization) =
                    fx.linked_attempt(sub.binding.clone(), &holds, "order-1");
                let id = authorization.id();
                let recorder = fx
                    .recorder(holds, Some(Arc::clone(&fx.writer)))
                    .with_operation(Some(attempt));
                recorder
                    .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                    .await
                    .unwrap();
                assert!(
                    fx.operation_record(attempt)["attempts"][0]["exposure"].is_object(),
                    "{label}: the consumption commits the exposure"
                );

                recorder.outcome(&sub.intent, &outcome).await;

                let record = fx.operation_record(attempt);
                assert_eq!(record["state"], "sent_outcome_unknown", "{label}: {record}");
                assert_eq!(record["result"]["tx_hash"], tx_hash.as_str(), "{label}");
                if let SubmissionOutcome::NotSent { code, .. } = &outcome {
                    assert!(
                        fx.receipts
                            .get(&sub.intent.envelope_hash)
                            .unwrap()
                            .is_some()
                    );
                    assert_eq!(record["result"]["error_code"], code.as_str());
                    assert_mint_duplicate_sequence(&fx, &sub, &[], &tx_hash);
                }
                assert!(
                    fx.authorization_record(id).get("native_release").is_none(),
                    "{label}: the spend stays counted"
                );
            }
        }

        /// A grant without holds, consumed by a recorder that sizes no window
        /// entries, records both stages of its attempt. The consumption commits
        /// the exposure with the attempt still `Sending`, and the outcome then
        /// records `SentOutcomeUnknown`.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn zero_entry_path_records_both_stages() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("operation-zero-entry", NOW);
            let sub = submission();
            let (attempt, authorization) = fx.linked_attempt(sub.binding.clone(), &[], "order-1");
            let recorder = fx
                .recorder(vec![], Some(Arc::clone(&fx.writer)))
                .with_operation(Some(attempt));

            recorder
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                .await
                .unwrap();
            let exposed = fx.operation_record(attempt);
            assert_eq!(exposed["state"], "sending", "{exposed}");
            assert_eq!(
                exposed["attempts"][0]["exposure"]["identity"]["classic"]["tx_hash"],
                sub.intent.tx_hash.as_str(),
                "{exposed}"
            );
            assert_eq!(reservations(&fx), 0);

            recorder
                .outcome(
                    &sub.intent,
                    &SubmissionOutcome::Success {
                        ledger: Some(1005),
                        created_at: None,
                    },
                )
                .await;
            let ended = fx.operation_record(attempt);
            assert_eq!(ended["state"], "sent_outcome_unknown", "{ended}");
            assert_eq!(ended["attempts"][0]["outcome"], "sent_outcome_unknown");
        }

        /// An authorization minted without holds is consumed by a recorder
        /// that sizes no window entries, and nothing is reserved.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn an_empty_entries_grant_still_consumes() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-empty", NOW);
            let sub = submission();
            let (id, authorization) = grant(&fx, &sub, &[], "approval-1");
            let recorder = fx.recorder(vec![], Some(Arc::clone(&fx.writer)));

            recorder
                .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                .expect("a grant without holds is consumed");

            assert!(!fx.is_open(id), "the record is used");
            assert_eq!(reservations(&fx), 0);
            assert_eq!(fx.audit_kinds(), ["value_action_pending"]);
        }

        /// A second grant for the same bytes after their receipt was lost
        /// refuses at mint with the blocking transaction hash; separately, an
        /// authenticated legacy v21 snapshot carrying an already-minted Open
        /// grant is still refused at the window check before consumption.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_second_grant_after_a_lost_receipt_refuses_at_the_window_check() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-lost-receipt", NOW);
            let sub = submission();
            let holds = holds(&fx, 100);
            let (first, authorization) = grant(&fx, &sub, &holds, "approval-1");
            fx.recorder(holds.clone(), Some(Arc::clone(&fx.writer)))
                .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                .unwrap();
            std::fs::remove_file(fx.receipts.file_path().unwrap()).unwrap();
            assert_mint_duplicate_sequence(&fx, &sub, &holds, &sub.intent.tx_hash);
            assert!(!fx.is_open(first), "the first record stays used");
            assert_eq!(reservations(&fx), 1);
            assert_eq!(fx.audit_kinds(), ["value_action_pending"]);

            // Authenticated legacy v21 snapshot control for the window precheck defense.
            let authorization = fx.seed_legacy_v21_grant(sub.binding.clone(), &holds, None, None);
            let second = authorization.id();
            #[cfg(feature = "test-hooks")]
            let _settlement =
                stellar_agent_test_support::AtomicBoolGuard::set(&SKIP_SETTLEMENT_PRECHECK);
            let error = wallet_refusal(
                fx.recorder(holds, Some(Arc::clone(&fx.writer)))
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization)),
            );

            assert_eq!(error.code(), "submission.tx_already_submitted");
            assert!(!fx.is_open(first), "the first record stays used");
            assert!(fx.is_open(second), "the second record stays open");
            assert_eq!(reservations(&fx), 1);
            assert!(
                receipt(&fx, &sub.intent).is_none(),
                "the receipt stage is undone"
            );
            assert_eq!(fx.audit_kinds(), ["value_action_pending"]);
            assert!(matches!(
                try_value_action_settlement(
                    &fx.writer
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                    &sub.intent.envelope_hash
                )
                .unwrap(),
                ValueActionSettlement::Owed(_)
            ));
        }

        /// With the window check skipped on an authenticated legacy v21 snapshot,
        /// the consumption itself finds the bytes reserved and refuses as a
        /// duplicate at the receipt stage, while current v22 mint refuses earlier.
        #[cfg(feature = "test-hooks")]
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_duplicate_at_the_consumption_takes_the_receipt_stage() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-duplicate", NOW);
            let sub = submission();
            let holds = holds(&fx, 100);
            let (first, authorization) = grant(&fx, &sub, &holds, "approval-1");
            fx.recorder(holds.clone(), Some(Arc::clone(&fx.writer)))
                .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                .unwrap();
            std::fs::remove_file(fx.receipts.file_path().unwrap()).unwrap();
            assert_mint_duplicate_sequence(&fx, &sub, &holds, &sub.intent.tx_hash);

            let authorization = fx.seed_legacy_v21_grant(sub.binding.clone(), &holds, None, None);
            let second = authorization.id();
            let result = {
                let _skip = stellar_agent_test_support::AtomicBoolGuard::set(&SKIP_WINDOW_PRECHECK);
                let _settlement =
                    stellar_agent_test_support::AtomicBoolGuard::set(&SKIP_SETTLEMENT_PRECHECK);
                fx.recorder(holds, Some(Arc::clone(&fx.writer)))
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
            };

            assert_eq!(
                wallet_refusal(result).code(),
                "submission.tx_already_submitted"
            );
            assert!(!fx.is_open(first));
            assert!(
                fx.is_open(second),
                "the refused consumption leaves the record open"
            );
            assert_eq!(reservations(&fx), 1, "the first submission's holds stay");
            assert!(receipt(&fx, &sub.intent).is_none());
            assert_eq!(
                fx.audit_kinds(),
                ["value_action_pending", "value_action_pending"],
                "both pending rows stay open"
            );
        }

        /// Exercises window ownership independently of retained audit ownership,
        /// asserting current mint refusal first and then legacy v21 consume defenses.
        #[cfg(feature = "test-hooks")]
        async fn empty_recorder_duplicate(skip_precheck: bool, second_has_holds: bool) {
            let fx = LedgerFixture::new("consume-empty-duplicate", NOW);
            let sub = submission();
            let entries = holds(&fx, 100);
            let (first, authorization) = grant(&fx, &sub, &entries, "approval-1");
            fx.recorder(entries.clone(), Some(Arc::clone(&fx.writer)))
                .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                .unwrap();
            let original_reservations = fx.window.pending_reservations(&fx.profile).unwrap();
            std::fs::remove_file(fx.receipts.file_path().unwrap()).unwrap();
            let second_entries = if second_has_holds { entries } else { vec![] };
            assert_mint_duplicate_sequence(&fx, &sub, &second_entries, &sub.intent.tx_hash);

            let authorization =
                fx.seed_legacy_v21_grant(sub.binding.clone(), &second_entries, None, None);
            let second = authorization.id();
            let result = {
                let _settlement =
                    stellar_agent_test_support::AtomicBoolGuard::set(&SKIP_SETTLEMENT_PRECHECK);
                let _skip = skip_precheck.then(|| {
                    stellar_agent_test_support::AtomicBoolGuard::set(&SKIP_WINDOW_PRECHECK)
                });
                fx.recorder(vec![], Some(Arc::clone(&fx.writer)))
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
            };
            assert_eq!(
                wallet_refusal(result).code(),
                "submission.tx_already_submitted"
            );
            assert!(!fx.is_open(first));
            assert!(fx.is_open(second));
            assert_eq!(
                fx.window.pending_reservations(&fx.profile).unwrap(),
                original_reservations,
                "the original reservation stays"
            );
            assert!(receipt(&fx, &sub.intent).is_none());
            let expected_rows = if skip_precheck { 2 } else { 1 };
            assert_eq!(
                fx.audit_kinds(),
                vec!["value_action_pending"; expected_rows]
            );
            assert!(matches!(
                try_value_action_settlement(
                    &fx.writer
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                    &sub.intent.envelope_hash
                )
                .unwrap(),
                ValueActionSettlement::Owed(_)
            ));
        }

        /// A recorder with no entries still checks the original reservation.
        #[cfg(feature = "test-hooks")]
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn an_empty_recorder_preserves_a_lost_receipts_open_row() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            empty_recorder_duplicate(false, true).await;
        }

        /// A duplicate refuses before a mismatched entries digest can close a row.
        #[cfg(feature = "test-hooks")]
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn duplicate_reservation_precedes_the_entries_comparison() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            empty_recorder_duplicate(true, true).await;
        }

        /// A grant without holds still refuses bytes with an existing reservation.
        #[cfg(feature = "test-hooks")]
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn duplicate_reservation_refuses_an_authorization_without_holds() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            empty_recorder_duplicate(true, false).await;
        }

        /// Different bytes at the same unresolved pair refuse at mint even without
        /// holds or a receipt; a fresh distinct pair still consumes cleanly.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn an_empty_recorder_consumes_unheld_bytes_after_a_lost_receipt() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-empty-unheld", NOW);
            let first_sub = submission();
            let entries = holds(&fx, 100);
            let (first, authorization) = grant(&fx, &first_sub, &entries, "approval-1");
            fx.recorder(entries, Some(Arc::clone(&fx.writer)))
                .consume_for_submission(&first_sub.intent, MainnetSubmitGrant::Tx(authorization))
                .unwrap();
            std::fs::remove_file(fx.receipts.file_path().unwrap()).unwrap();
            // Different bytes at the same unresolved pair must refuse at mint even with no holds or receipt.
            let same_pair = rebuilt_submission();
            assert_ne!(
                first_sub.intent.envelope_hash,
                same_pair.intent.envelope_hash
            );
            assert_mint_duplicate_sequence(&fx, &same_pair, &[], &first_sub.intent.tx_hash);
            assert_eq!(reservations(&fx), 1);
            assert_eq!(fx.audit_kinds(), ["value_action_pending"]);

            // A distinct pair still consumes cleanly while preserving the first hold.
            let fresh_pair = distinct_sequence_submission(fixtures::SEQUENCE + 1);
            let (second, authorization) = grant(&fx, &fresh_pair, &[], "approval-2");
            fx.recorder(vec![], Some(Arc::clone(&fx.writer)))
                .consume_for_submission(&fresh_pair.intent, MainnetSubmitGrant::Tx(authorization))
                .unwrap();
            fx.assert_used_without_holds(first);
            fx.assert_used_without_holds(second);
            assert_eq!(reservations(&fx), 1);
            assert_eq!(
                fx.audit_kinds(),
                ["value_action_pending", "value_action_pending"]
            );
        }

        /// Replays a consumed envelope with no reservation after its receipt
        /// is lost: current mint refuses immediately, and an authenticated legacy
        /// v21 snapshot still refuses at retained audit ownership before any row.
        #[cfg(feature = "test-hooks")]
        async fn stateless_duplicate(uncovered_tip: bool, tip_error: bool) {
            let fx = LedgerFixture::new("consume-stateless-duplicate", NOW);
            let sub = submission();
            let (first, authorization) = grant(&fx, &sub, &[], "approval-1");
            fx.recorder(vec![], Some(Arc::clone(&fx.writer)))
                .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                .unwrap();
            std::fs::remove_file(fx.receipts.file_path().unwrap()).unwrap();
            assert_mint_duplicate_sequence(&fx, &sub, &[], &sub.intent.tx_hash);
            assert_eq!(fx.audit_kinds(), ["value_action_pending"]);

            let authorization = fx.seed_legacy_v21_grant(sub.binding.clone(), &[], None, None);
            let second = authorization.id();
            let result = {
                let _uncovered = uncovered_tip.then(|| {
                    stellar_agent_test_support::AtomicBoolGuard::set(&UNCOVERED_AUTHORIZED_TIP)
                });
                if tip_error {
                    fx.anchors.fail_next_writes(64);
                }
                fx.recorder(vec![], Some(Arc::clone(&fx.writer)))
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
            };

            assert_eq!(
                wallet_refusal(result).code(),
                "submission.tx_already_submitted"
            );
            assert!(!fx.is_open(first), "the original authorization stays used");
            assert!(fx.is_open(second), "the fresh authorization stays open");
            assert_eq!(reservations(&fx), 0, "the original policy had no holds");
            assert!(
                receipt(&fx, &sub.intent).is_none(),
                "the receipt stage is undone"
            );
            assert!(
                matches!(
                    try_value_action_settlement(
                        &fx.writer
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner),
                        &sub.intent.envelope_hash
                    )
                    .unwrap(),
                    ValueActionSettlement::Owed(_)
                ),
                "the original settlement stays owed"
            );
            assert_eq!(
                fx.audit_kinds(),
                ["value_action_pending"],
                "no later row is written"
            );
        }

        /// Retained audit ownership protects a consumed envelope without holds.
        #[cfg(feature = "test-hooks")]
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn stateless_duplicate_refuses_before_a_new_row() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            stateless_duplicate(false, false).await;
        }

        /// An uncovered later tip cannot close the original stateless submission.
        #[cfg(feature = "test-hooks")]
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn stateless_duplicate_refuses_before_an_uncovered_tip() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            stateless_duplicate(true, false).await;
        }

        /// A later tip read error cannot close the original stateless submission.
        #[cfg(feature = "test-hooks")]
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn stateless_duplicate_refuses_before_a_tip_error() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            stateless_duplicate(false, true).await;
        }

        /// An endpoint report with a lost receipt refuses resend and preserves
        /// the original pending audit row.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn endpoint_outcomes_keep_stateless_consumption_open() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for (label, outcome) in [
                (
                    "rejected",
                    SubmissionOutcome::Rejected {
                        code: "transaction.failed".to_owned(),
                        error: "definitive refusal".to_owned(),
                        sequence_unused: true,
                    },
                ),
                (
                    "failed",
                    SubmissionOutcome::OnChainFailed {
                        code: "transaction.failed".to_owned(),
                    },
                ),
                (
                    "succeeded",
                    SubmissionOutcome::Success {
                        ledger: Some(512),
                        created_at: Some(1_800_000_001),
                    },
                ),
            ] {
                let fx = LedgerFixture::new(label, NOW);
                let sub = submission();
                let (first, authorization) = grant(&fx, &sub, &[], "approval-1");
                let recorder = fx.recorder(vec![], Some(Arc::clone(&fx.writer)));
                recorder
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                    .unwrap();
                recorder.outcome(&sub.intent, &outcome).await;
                if label == "succeeded" {
                    let stored = receipt(&fx, &sub.intent).unwrap();
                    assert_eq!(
                        stored.status,
                        ReceiptStatus::Pending,
                        "primary SUCCESS leaves mainnet receipt unresolved"
                    );
                    assert_eq!(stored.ledger, None);
                }
                assert_eq!(fx.audit_kinds(), ["value_action_pending"]);
                std::fs::remove_file(fx.receipts.file_path().unwrap()).unwrap();
                assert_mint_duplicate_sequence(&fx, &sub, &[], &sub.intent.tx_hash);
                fx.assert_used_without_holds(first);
                assert_eq!(fx.audit_kinds(), ["value_action_pending"]);

                // Separately verify the later consume defense on an authenticated legacy v21 snapshot.
                let authorization = fx.seed_legacy_v21_grant(sub.binding.clone(), &[], None, None);
                let second = authorization.id();
                let error = wallet_refusal(
                    recorder
                        .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization)),
                );

                assert_eq!(error.code(), "submission.tx_already_submitted");
                fx.assert_used_without_holds(first);
                assert!(fx.is_open(second), "the resend's grant stays open");
                assert_eq!(reservations(&fx), 0);
                assert!(receipt(&fx, &sub.intent).is_none());
                assert_eq!(
                    fx.audit_kinds(),
                    ["value_action_pending"],
                    "an uncertain original refuses the resend before any new row"
                );
                assert!(matches!(
                    try_value_action_settlement(
                        &fx.writer
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner),
                        &sub.intent.envelope_hash
                    )
                    .unwrap(),
                    ValueActionSettlement::Owed(_)
                ));
            }
        }

        /// A settlement read error removes only the receipt and preserves the
        /// open grant without appending a pending or closing row.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_settlement_lookup_error_takes_the_receipt_stage() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-settlement-error", NOW);
            let sub = submission();
            let (id, authorization) = grant(&fx, &sub, &[], "approval-1");
            let audit_path = fx.profile.audit_log_path.clone();
            let before = std::fs::read(&audit_path).unwrap();
            // A directory at an archive's name makes the reader fail while the
            // writer remains usable.
            let mut archive = audit_path.clone().into_os_string();
            archive.push(".20260428T123456");
            std::fs::create_dir(archive).unwrap();

            let error = wallet_refusal(
                fx.recorder(vec![], Some(Arc::clone(&fx.writer)))
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization)),
            );

            assert_eq!(error.code(), "submission.record_unavailable");
            assert!(error.to_string().contains("audit settlement lookup failed"));
            assert!(fx.is_open(id));
            assert_eq!(reservations(&fx), 0);
            assert!(receipt(&fx, &sub.intent).is_none());
            assert_eq!(std::fs::read(audit_path).unwrap(), before);
        }

        /// The settlement lookup reads through the held guard: a failed row
        /// appended past the writer's verified tip does not settle the owed
        /// pending row, so the precheck refuses the bytes as submitted.
        #[test]
        #[serial(clock)]
        #[serial]
        fn the_precheck_reads_through_the_held_guard() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-settlement-bound", NOW);
            let sub = submission();
            let recorder = fx.recorder(vec![], Some(Arc::clone(&fx.writer)));
            fx.writer
                .lock()
                .unwrap()
                .write_entry(recorder.pending_entry(&sub.intent))
                .unwrap();
            stellar_agent_core::audit_log::test_helpers::append_forged_entry(
                &fx.profile.audit_log_path,
                AuditEntry::new_value_action_failed(
                    "stellar_pay_commit",
                    Some("stellar:pubnet".to_owned()),
                    vec![],
                    "6ba7aaac...69060003",
                    "submission.failed",
                    PolicyDecision::Allow,
                    Some(sub.intent.envelope_hash.clone()),
                    None,
                    None,
                    "req-forged-failed",
                ),
                |_| None,
            );

            let guard = fx.writer.lock().unwrap();
            let error = recorder
                .settlement_precheck(&guard, &sub.intent)
                .unwrap_err();
            assert_eq!(error.code(), "submission.tx_already_submitted");
        }

        /// A planted quarantine row whose count reaches back over the owed
        /// pending row hides nothing once the operator's re-anchor quarantines
        /// it: the precheck refuses the bytes as submitted, as it does without
        /// the planted row.
        #[test]
        #[serial(clock)]
        #[serial]
        fn a_quarantined_forged_quarantine_row_leaves_the_precheck_refusing() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            use stellar_agent_core::audit_log::tip_anchor::InMemoryTipAnchorStore;
            use stellar_agent_core::audit_log::writer::ReanchorAcknowledgement;
            use stellar_agent_core::audit_log::{KeyedAuditAccess, TipAnchorStore};

            let fx = LedgerFixture::new("consume-settlement-quarantine", NOW);
            let sub = submission();
            let recorder = fx.recorder(vec![], Some(Arc::clone(&fx.writer)));
            let path = fx.dir.path().join("quarantine.jsonl");
            let store = Arc::new(InMemoryTipAnchorStore::new());
            let key = [0x5c; 32];
            let open = || {
                AuditWriter::open(
                    path.clone(),
                    Some(KeyedAuditAccess::new(
                        zeroize::Zeroizing::new(key),
                        Arc::clone(&store) as Arc<dyn TipAnchorStore>,
                    )),
                )
                .unwrap()
            };
            open()
                .write_entry(recorder.pending_entry(&sub.intent))
                .unwrap();
            stellar_agent_core::audit_log::test_helpers::append_forged_entry(
                &path,
                AuditEntry::new_audit_entries_quarantined(1_000, "req-forged-quarantine"),
                |_| None,
            );
            let mut repair = AuditWriter::open_for_reanchor(
                path.clone(),
                Some(zeroize::Zeroizing::new(key)),
                Arc::clone(&store) as Arc<dyn TipAnchorStore>,
            )
            .unwrap();
            let report = repair
                .reanchor_acknowledging(&[
                    ReanchorAcknowledgement::UnauthenticatedTail,
                    ReanchorAcknowledgement::Rollback,
                ])
                .unwrap();
            assert_eq!(report.quarantined, 1);
            drop(repair);

            let writer = open();
            let error = recorder
                .settlement_precheck(&writer, &sub.intent)
                .unwrap_err();
            assert_eq!(error.code(), "submission.tx_already_submitted");
        }

        /// The row-writing step acquires the writer guard before looking up an
        /// owed row, so a lock refusal wins over that row's duplicate refusal.
        #[test]
        #[serial(clock)]
        #[serial]
        fn the_settlement_lookup_requires_the_writer_guard() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-settlement-guard", NOW);
            let sub = submission();
            let recorder = fx.recorder(vec![], Some(Arc::clone(&fx.writer)));
            fx.writer
                .lock()
                .unwrap()
                .write_entry(recorder.pending_entry(&sub.intent))
                .unwrap();
            let (error, reached) = recorder
                .write_pending_row_with_facts(&fx.writer, &sub.intent)
                .unwrap_err();
            assert_eq!(error.code(), "submission.tx_already_submitted");
            assert_eq!(reached, UnwoundAfter::Receipt);
            assert_eq!(fx.audit_kinds(), ["value_action_pending"]);

            let writer = Arc::clone(&fx.writer);
            assert!(
                std::thread::spawn(move || {
                    let _guard = writer.lock().unwrap();
                    panic!("poison the audit writer for the lock refusal");
                })
                .join()
                .is_err()
            );

            let (error, reached) = recorder
                .write_pending_row_with_facts(&fx.writer, &sub.intent)
                .unwrap_err();

            assert_eq!(error.code(), "submission.record_unavailable");
            assert!(error.to_string().contains("audit writer mutex is poisoned"));
            assert_eq!(reached, UnwoundAfter::Receipt);
            assert_eq!(fx.audit_kinds(), ["value_action_pending"]);
            assert!(matches!(
                try_value_action_settlement(
                    &fx.writer
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                    &sub.intent.envelope_hash
                )
                .unwrap(),
                ValueActionSettlement::Owed(_)
            ));
        }

        /// Different bytes at the same unresolved pair refuse at mint even without
        /// holds or a receipt; a fresh distinct pair consumes after a stateless receipt loss.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn stateless_fresh_bytes_consume_after_a_lost_receipt() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-stateless-fresh", NOW);
            let original = submission();
            let (first, authorization) = grant(&fx, &original, &[], "approval-1");
            fx.recorder(vec![], Some(Arc::clone(&fx.writer)))
                .consume_for_submission(&original.intent, MainnetSubmitGrant::Tx(authorization))
                .unwrap();
            std::fs::remove_file(fx.receipts.file_path().unwrap()).unwrap();
            let same_pair = rebuilt_submission();
            assert_ne!(
                original.intent.envelope_hash,
                same_pair.intent.envelope_hash
            );
            assert_mint_duplicate_sequence(&fx, &same_pair, &[], &original.intent.tx_hash);
            assert_eq!(fx.audit_kinds(), ["value_action_pending"]);

            let fresh = distinct_sequence_submission(fixtures::SEQUENCE + 1);
            let (second, authorization) = grant(&fx, &fresh, &[], "approval-2");
            fx.recorder(vec![], Some(Arc::clone(&fx.writer)))
                .consume_for_submission(&fresh.intent, MainnetSubmitGrant::Tx(authorization))
                .unwrap();
            fx.assert_used_without_holds(first);
            fx.assert_used_without_holds(second);
            assert_eq!(reservations(&fx), 0);
            assert!(receipt(&fx, &fresh.intent).unwrap().submitted);
            assert_eq!(
                fx.audit_kinds(),
                ["value_action_pending", "value_action_pending"]
            );
            assert!(matches!(
                try_value_action_settlement(
                    &fx.writer
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                    &original.intent.envelope_hash
                )
                .unwrap(),
                ValueActionSettlement::Owed(_)
            ));
        }

        /// An uncovered tip for fresh bytes closes only that submission's row.
        #[cfg(feature = "test-hooks")]
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn an_uncovered_tip_closes_a_fresh_submissions_row() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-uncovered", NOW);
            let sub = submission();
            let (id, authorization) = grant(&fx, &sub, &[], "approval-1");
            let result = {
                let _uncovered =
                    stellar_agent_test_support::AtomicBoolGuard::set(&UNCOVERED_AUTHORIZED_TIP);
                fx.recorder(vec![], Some(Arc::clone(&fx.writer)))
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
            };
            assert_eq!(refused(result), CheckedPrecondition::AuditNotAnchored);
            assert!(fx.is_open(id));
            assert!(receipt(&fx, &sub.intent).is_none());
            assert_eq!(
                fx.audit_kinds(),
                ["value_action_pending", "value_action_failed"]
            );
        }

        /// A receipt that cannot be marked submitted after the consumption
        /// releases the converted holds and closes the row; the record stays
        /// used.
        #[cfg(feature = "test-hooks")]
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_failed_mark_submitted_releases_the_converted_holds() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-mark-submitted", NOW);
            let sub = submission();
            let holds = holds(&fx, 100);
            let (id, authorization) = grant(&fx, &sub, &holds, "approval-1");

            let result = {
                let _fail = stellar_agent_test_support::AtomicBoolGuard::set(&FAIL_MARK_SUBMITTED);
                fx.recorder(holds, Some(Arc::clone(&fx.writer)))
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
            };

            assert_eq!(
                wallet_refusal(result).code(),
                "submission.record_unavailable"
            );
            assert!(!fx.is_open(id), "the record stays used");
            assert_eq!(reservations(&fx), 0, "the converted holds are released");
            assert!(receipt(&fx, &sub.intent).is_none());
            assert_eq!(
                fx.audit_kinds(),
                ["value_action_pending", "value_action_failed"]
            );
        }

        /// A total-budget entry of `amount` under the fixture's pinned policy.
        fn total_hold_of(
            fx: &LedgerFixture,
            amount: i128,
        ) -> stellar_agent_core::policy::v1::criteria::state_store::WindowEntry {
            use stellar_agent_core::policy::v1::criteria::state_store::{
                StateKey, WindowEntry, WindowLimit,
            };
            WindowEntry::new(
                StateKey::new(&fx.name, 1, "total:native", 0),
                fx.now,
                amount,
                WindowLimit::Total {
                    asset: "native".to_owned(),
                    max_stroops: 10,
                },
            )
            .with_epoch(Some(fixtures::POLICY_DIGEST))
        }

        /// A total-budget hold of 6 under the fixture's pinned policy.
        fn total_holds(
            fx: &LedgerFixture,
        ) -> Vec<stellar_agent_core::policy::v1::criteria::state_store::WindowEntry> {
            vec![total_hold_of(fx, 6)]
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn empty_recorder_failed_mark_releases_only_its_grant_holds() {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let fx = LedgerFixture::new("empty-recorder-release", NOW);
            let sub = submission();
            let mut entries = total_holds(&fx);
            entries.extend(holds(&fx, 100));
            let (id, authorization) = grant(&fx, &sub, &entries, "empty-recorder");
            assert_mint_duplicate_sequence(
                &fx,
                &rebuilt_submission(),
                &[total_hold_of(&fx, 2)],
                &sub.intent.tx_hash,
            );
            let (other, _) = grant(
                &fx,
                &distinct_sequence_submission(fixtures::SEQUENCE + 1),
                &[total_hold_of(&fx, 2)],
                "other",
            );
            struct Reset;
            impl Drop for Reset {
                fn drop(&mut self) {
                    TEST_FAIL_MARK_SUBMITTED.set(false);
                }
            }
            let _reset = Reset;
            TEST_FAIL_MARK_SUBMITTED.set(true);
            let error = fx
                .recorder(vec![], Some(fx.writer.clone()))
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                .await
                .unwrap_err();
            assert_eq!(error.code(), "submission.record_unavailable");
            assert!(!fx.is_open(id), "Used never reopens");
            assert!(fx.is_open(other), "another grant stays open");
            assert!(receipt(&fx, &sub.intent).is_none());
            assert_eq!(
                reservations(&fx),
                0,
                "converted rows release with the call-local proof"
            );
            fx.window
                .record_authorized(&fx.profile, &[total_hold_of(&fx, 8)])
                .unwrap();
            assert!(
                fx.window
                    .record_authorized(&fx.profile, &[total_hold_of(&fx, 1)])
                    .is_err(),
                "unrelated two-stroop hold survives"
            );
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn operation_consumption_writer_poison_returns_no_proof() {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let fx = LedgerFixture::new("consume-second-writer-poison", NOW);
            let sub = submission();
            let entries = holds(&fx, 100);
            let (attempt, authorization) =
                fx.linked_attempt(sub.binding.clone(), &entries, "poison");
            let id = authorization.id();
            let writer = fx.writer.clone();
            struct Reset;
            impl Drop for Reset {
                fn drop(&mut self) {
                    BEFORE_AUTHORIZED_CONSUME.take();
                }
            }
            let _reset = Reset;
            BEFORE_AUTHORIZED_CONSUME.set(Some(Box::new(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _held = writer.lock().unwrap();
                    panic!("poison the consumption writer after append");
                }));
                assert!(result.is_err());
            })));
            let recorder = fx
                .recorder(entries, Some(fx.writer.clone()))
                .with_operation(Some(attempt));
            let error = recorder
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                .await
                .unwrap_err();
            assert_eq!(error.code(), "submission.record_unavailable");
            assert!(error.message().contains("audit writer mutex is poisoned"));
            assert!(fx.is_open(id), "no consumption occurs");
            assert_eq!(reservations(&fx), 0);
            assert!(receipt(&fx, &sub.intent).is_none());
            assert_eq!(
                fx.operation_record(attempt)["state"],
                "sending",
                "failed best-effort end preserves recovery"
            );
            assert!(
                matches!(
                    fx.writer.try_lock(),
                    Err(std::sync::TryLockError::Poisoned(_))
                ),
                "the poisoned guard is released"
            );
        }

        #[cfg(feature = "test-hooks")]
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn authorized_shared_observers_see_released_guards_and_committed_identity() {
            use std::sync::atomic::{AtomicUsize, Ordering};
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let _hooks = PresendHooks;
            for entries in [false, true] {
                for operation in [false, true] {
                    let fx = LedgerFixture::new("shared-authorized-observers", NOW);
                    let sub = submission();
                    let holds = if entries { holds(&fx, 100) } else { vec![] };
                    let (attempt, authorization) = if operation {
                        let (attempt, authorization) =
                            fx.linked_attempt(sub.binding.clone(), &holds, "shared");
                        (Some(attempt), authorization)
                    } else {
                        (None, grant(&fx, &sub, &holds, "shared").1)
                    };
                    let id = authorization.id();
                    let recorder = fx
                        .recorder(holds, Some(fx.writer.clone()))
                        .with_operation(attempt);
                    let pending = Arc::new(AtomicUsize::new(0));
                    let phase = Arc::new(AtomicUsize::new(0));
                    let consumption_locks = Arc::new(AtomicUsize::new(0));
                    let lock_phase = phase.clone();
                    let lock_count = consumption_locks.clone();
                    let lock_writer = fx.writer.clone();
                    let _window_locks =
                        stellar_agent_core::policy::state_lock::lock_requests::observe(move |_| {
                            if lock_phase.load(Ordering::SeqCst) == 1 {
                                lock_count.fetch_add(1, Ordering::SeqCst);
                                assert_eq!(
                                    lock_writer.try_lock().is_err(),
                                    operation,
                                    "operation consumption nests writer before window"
                                );
                            }
                        });
                    let pending_count = pending.clone();
                    let pending_phase = phase.clone();
                    let writer = fx.writer.clone();
                    let _pending =
                        observe_pending_writer_for_test(Arc::new(move |profile, window| {
                            pending_count.fetch_add(1, Ordering::SeqCst);
                            assert!(
                                writer.try_lock().is_ok(),
                                "pending boundary releases writer"
                            );
                            window.pending_reservations(profile).unwrap();
                            pending_phase.store(1, Ordering::SeqCst);
                        }));
                    let marked = Arc::new(AtomicUsize::new(0));
                    let mark_count = marked.clone();
                    let mark_phase = phase.clone();
                    *AFTER_RECEIPT_MARK_HOOK.lock().unwrap() = Some(Arc::new(move |r, i| {
                        mark_phase.store(2, Ordering::SeqCst);
                        mark_count.fetch_add(1, Ordering::SeqCst);
                        assert!(r.audit.as_ref().unwrap().try_lock().is_ok());
                        assert!(r.receipts.get(&i.envelope_hash).unwrap().unwrap().submitted);
                        assert_eq!(
                            r.window.pending_reservations(r.profile).unwrap().len(),
                            usize::from(entries)
                        );
                    }));
                    let proof = recorder
                        .pre_send_authorized(
                            &sub.intent,
                            MainnetSubmitGrant::Tx(authorization).into(),
                        )
                        .await
                        .unwrap();
                    assert_eq!(
                        pending.load(Ordering::SeqCst),
                        1,
                        "one shared pending observer"
                    );
                    assert_eq!(
                        marked.load(Ordering::SeqCst),
                        1,
                        "one shared completion observer"
                    );
                    assert_eq!(proof.authorization_id(), id);
                    assert!(consumption_locks.load(Ordering::SeqCst) > 0);
                    assert!(!fx.is_open(id));
                }
            }
        }

        /// The receipt is marked submitted; inside that window a public
        /// not-sent report runs on the same recorder; the sender proceeds.
        /// Nothing is released, and a second admission of 10 refuses.
        #[cfg(feature = "test-hooks")]
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_public_not_sent_report_after_the_receipt_mark_releases_nothing() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let fx = LedgerFixture::new("consume-mark-race", NOW);
            let sub = submission();
            let holds = total_holds(&fx);
            let (_, authorization) = grant(&fx, &sub, &holds, "approval-1");
            let recorder = fx.recorder(holds, Some(Arc::clone(&fx.writer)));
            *AFTER_RECEIPT_MARK_HOOK.lock().unwrap() = Some(Arc::new(
                |recorder: &WalletSubmissionRecorder<'_>, intent: &SubmissionIntent| {
                    recorder.report_not_sent(intent, "network.rpc_timeout");
                },
            ));
            let sent = recorder
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                .await;
            *AFTER_RECEIPT_MARK_HOOK.lock().unwrap() = None;
            sent.expect("the sender proceeds to send");
            assert_eq!(
                reservations(&fx),
                1,
                "a public report after the receipt mark released the debit"
            );
            let again = fx
                .window
                .record_authorized(&fx.profile, &[total_hold_of(&fx, 10)]);
            assert!(
                matches!(again, Err(WindowStoreError::PolicyDenied { .. })),
                "another 10 admitted: {again:?}"
            );
        }

        /// A consumed grant whose receipt cannot be marked submitted sent no
        /// byte, so its unwind releases the total debit of that attempt.
        #[cfg(feature = "test-hooks")]
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_failed_mark_submitted_releases_the_total_debit() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let fx = LedgerFixture::new("consume-mark-total", NOW);
            let sub = submission();
            let holds = total_holds(&fx);
            let (id, authorization) = grant(&fx, &sub, &holds, "approval-1");

            let result = {
                let _fail = stellar_agent_test_support::AtomicBoolGuard::set(&FAIL_MARK_SUBMITTED);
                fx.recorder(holds, Some(Arc::clone(&fx.writer)))
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
            };

            assert_eq!(
                wallet_refusal(result).code(),
                "submission.record_unavailable"
            );
            assert!(!fx.is_open(id), "the record stays used");
            assert_eq!(
                reservations(&fx),
                0,
                "bytes never leave but the authorized debit stays charged"
            );
            assert!(receipt(&fx, &sub.intent).is_none());
        }

        /// A consumed grant whose submission is reported unsent after
        /// `pre_send_authorized` returned keeps its total debit.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_reported_non_send_keeps_the_authorized_total_debit() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            let fx = LedgerFixture::new("consume-not-sent-total", NOW);
            let sub = submission();
            let holds = total_holds(&fx);
            let (_, authorization) = grant(&fx, &sub, &holds, "approval-1");
            let recorder = fx.recorder(holds, Some(Arc::clone(&fx.writer)));
            recorder
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                .await
                .unwrap();
            recorder
                .outcome(
                    &sub.intent,
                    &SubmissionOutcome::NotSent {
                        code: "network.rpc_timeout".to_owned(),
                        error: "send-by passed".to_owned(),
                    },
                )
                .await;
            assert_eq!(reservations(&fx), 1, "a reported non-send keeps the total");
        }

        /// A receipt for the same source and sequence refuses the claim,
        /// before anything of this submission is written or consumed.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_duplicate_sequence_refuses_before_the_consumption() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-sequence", NOW);
            let sub = submission();
            let holds = holds(&fx, 100);
            let (id, authorization) = grant(&fx, &sub, &holds, "approval-1");
            fx.receipts
                .begin_submission_with_approval(
                    stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                    &"cd".repeat(32),
                    &"ef".repeat(32),
                    &sub.intent.source,
                    sub.intent.sequence,
                    0,
                    100,
                    None,
                )
                .unwrap();

            let error = wallet_refusal(
                fx.recorder(holds, Some(Arc::clone(&fx.writer)))
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization)),
            );

            assert_eq!(error.code(), "submission.tx_already_submitted");
            assert!(fx.is_open(id), "the record stays open");
            assert_eq!(reservations(&fx), 0);
            assert!(fx.audit_kinds().is_empty());
        }

        /// Without an audit writer the grant is refused before the receipt,
        /// the row, or the consumption.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_missing_audit_writer_refuses_before_anything_is_recorded() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-no-writer", NOW);
            let sub = submission();
            let holds = holds(&fx, 100);
            let (id, authorization) = grant(&fx, &sub, &holds, "approval-1");

            assert_eq!(
                refused(
                    fx.recorder(holds, None)
                        .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                ),
                CheckedPrecondition::AuditNotAnchored
            );
            assert!(fx.is_open(id));
            assert!(receipt(&fx, &sub.intent).is_none());
            assert!(fx.audit_kinds().is_empty());
        }

        /// A pending row the tip anchor does not cover, because its anchor
        /// write and the writer's repair of it fail, refuses before the
        /// consumption and closes the row; every hold stays with the open
        /// record.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn an_anchor_that_does_not_cover_the_row_refuses_before_the_consumption() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-anchor", NOW);
            let sub = submission();
            let holds = holds(&fx, 100);
            let (id, authorization) = grant(&fx, &sub, &holds, "approval-1");
            fx.anchors.fail_next_writes(64);

            let error = wallet_refusal(
                fx.recorder(holds, Some(Arc::clone(&fx.writer)))
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization)),
            );
            assert_eq!(error.code(), "submission.record_unavailable");
            assert!(error.message().contains(AFTER_ROW_CONTEXT), "{error:?}");
            assert!(
                error.message().contains("audit.tip_anchor_unavailable"),
                "{error:?}"
            );
            assert!(fx.is_open(id), "the record stays open");
            assert_eq!(reservations(&fx), 0);
            assert!(receipt(&fx, &sub.intent).is_none());
            assert_eq!(
                fx.audit_kinds(),
                ["value_action_pending", "value_action_failed"]
            );
        }

        /// A total-budget reservation whose pre-send step refuses after the
        /// reservation is written is released through its writer's
        /// capability. Once `pre_send` returns, a not-sent report keeps the
        /// total charged.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn the_unsent_capability_releases_the_total_only_before_the_send() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            use stellar_agent_core::policy::v1::criteria::state_store::{
                StateKey, WindowEntry, WindowLimit,
            };
            let digest = [0x5a; 32];
            let total = |fx: &LedgerFixture| {
                vec![
                    WindowEntry::new(
                        StateKey::new(&fx.name, 1, "total:native", 0),
                        fx.now,
                        6,
                        WindowLimit::Total {
                            asset: "native".to_owned(),
                            max_stroops: 10,
                        },
                    )
                    .with_epoch(Some(digest)),
                ]
            };
            let sub = submission();

            let fx = LedgerFixture::new("unsent-total", NOW);
            fx.repin(digest);
            fx.anchors.fail_next_writes(64);
            let error = fx
                .recorder(total(&fx), Some(Arc::clone(&fx.writer)))
                .pre_send(&sub.intent)
                .await
                .unwrap_err();
            assert_eq!(error.code(), "submission.record_unavailable");
            assert_eq!(reservations(&fx), 0, "the unsent total is released");

            let fx = LedgerFixture::new("sent-total", NOW);
            fx.repin(digest);
            let recorder = fx.recorder(total(&fx), Some(Arc::clone(&fx.writer)));
            recorder.pre_send(&sub.intent).await.unwrap();
            recorder
                .outcome(
                    &sub.intent,
                    &SubmissionOutcome::NotSent {
                        code: "network.rpc_timeout".to_owned(),
                        error: "send-by passed".to_owned(),
                    },
                )
                .await;
            assert_eq!(reservations(&fx), 1, "a reported non-send keeps the total");
        }

        /// A reservation sized under a policy other than the pinned one
        /// refuses the send under `policy.total_epoch_stale`, and a retired
        /// or unreadable epoch keeps its own code through the same adapter.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_reservation_epoch_refusal_keeps_its_code() {
            let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                guard_home
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _guard_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
            use stellar_agent_core::policy::v1::criteria::state_store::{
                StateKey, WindowEntry, WindowLimit,
            };
            let fx = LedgerFixture::new("stale-total", NOW);
            let stale = vec![
                WindowEntry::new(
                    StateKey::new(&fx.name, 1, "total:native", 0),
                    fx.now,
                    6,
                    WindowLimit::Total {
                        asset: "native".to_owned(),
                        max_stroops: 10,
                    },
                )
                .with_epoch(Some([0x5b; 32])),
            ];
            let sub = submission();
            let error = fx
                .recorder(stale, Some(Arc::clone(&fx.writer)))
                .pre_send(&sub.intent)
                .await
                .unwrap_err();
            assert_eq!(error.code(), "policy.total_epoch_stale");
            assert_eq!(reservations(&fx), 0);
            for (error, code) in [
                (
                    WindowStoreError::TotalEpochRetired,
                    "policy.total_epoch_retired",
                ),
                (
                    WindowStoreError::TotalEpochUnavailable {
                        detail: "pin unreadable".to_owned(),
                    },
                    "policy.total_epoch_unavailable",
                ),
            ] {
                assert_eq!(reservation_refusal(error, &sub.intent).code(), code);
            }
        }

        /// A charge of `i128::MAX` under a limit of `i128::MAX` leaves no
        /// room: a reservation of 1 overflows the total. The send returns the
        /// total-budget denial, reserves nothing, and the rendered envelope
        /// keeps that code.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_total_overflow_refuses_as_budget_exhausted() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            use stellar_agent_core::policy::v1::criteria::state_store::{
                StateKey, WindowEntry, WindowLimit,
            };
            let fx = LedgerFixture::new("overflow-total", NOW);
            let total = |amount: i128| {
                WindowEntry::new(
                    StateKey::new(&fx.name, 1, "total:native", 0),
                    fx.now,
                    amount,
                    WindowLimit::Total {
                        asset: "native".to_owned(),
                        max_stroops: i128::MAX,
                    },
                )
                .with_epoch(Some(fixtures::POLICY_DIGEST))
            };
            fx.window
                .record_authorized(&fx.profile, &[total(i128::MAX)])
                .unwrap();
            let sub = submission();
            let error = fx
                .recorder(vec![total(1)], Some(Arc::clone(&fx.writer)))
                .pre_send(&sub.intent)
                .await
                .unwrap_err();
            assert_eq!(error.code(), "policy.deny.total_budget_exhausted");
            assert!(
                matches!(&error, WalletError::PolicyDenied { reason }
                if **reason == stellar_agent_core::policy::DenyReason::TotalBudgetExhausted {
                    asset: "native".into(), max_stroops: i128::MAX, remaining_stroops: 0,
                }),
                "{error:?}"
            );
            assert_eq!(reservations(&fx), 0);
            let envelope =
                crate::submission_flow::submission_error_envelope(&error, "AAAA", "tx status");
            assert_eq!(
                envelope.error.as_ref().unwrap().code,
                "policy.deny.total_budget_exhausted"
            );
        }

        /// A pending row that cannot be appended, behind an outbox row that
        /// does not parse, refuses before the consumption: no row exists, and
        /// the record stays open.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_pending_row_that_cannot_be_appended_refuses_before_the_consumption() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-append", NOW);
            let sub = submission();
            let holds = holds(&fx, 100);
            let (id, authorization) = grant(&fx, &sub, &holds, "approval-1");
            let outbox = AuditOutbox::for_log(
                &fx.profile.audit_log_path,
                crate::keyring::KeyringTipAnchorStore::shared(
                    &fx.profile.audit_log_hash_chain_key_id,
                    &fx.profile.audit_log_path,
                ),
            );
            std::fs::write(outbox.path(), b"not an audit entry\n").unwrap();

            let error = wallet_refusal(
                fx.recorder(holds, Some(Arc::clone(&fx.writer)))
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization)),
            );

            assert_eq!(error.code(), "submission.record_unavailable");
            assert!(error.message().contains(APPEND_CONTEXT), "{error:?}");
            assert!(fx.is_open(id));
            assert!(receipt(&fx, &sub.intent).is_none());
            assert!(fx.audit_kinds().is_empty());
        }

        /// A pending row whose append fails while the writer still accepts
        /// the next row refuses at the receipt stage: no closing row is
        /// written for a row that never landed, while the closing-row path
        /// itself still appends.
        #[cfg(feature = "test-hooks")]
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_pending_row_append_failure_takes_the_receipt_stage() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-append-transient", NOW);
            let sub = submission();
            let holds = holds(&fx, 100);
            let (id, authorization) = grant(&fx, &sub, &holds, "approval-1");
            let recorder = fx.recorder(holds, Some(Arc::clone(&fx.writer)));

            let error = {
                let _fail =
                    stellar_agent_test_support::AtomicBoolGuard::set(&FAIL_PENDING_ROW_APPEND);
                wallet_refusal(
                    recorder
                        .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization)),
                )
            };

            assert_eq!(error.code(), "submission.record_unavailable");
            assert!(error.message().contains(APPEND_CONTEXT), "{error:?}");
            assert!(fx.is_open(id), "the record stays open");
            assert_eq!(reservations(&fx), 0);
            assert!(receipt(&fx, &sub.intent).is_none());
            assert!(
                fx.audit_kinds().is_empty(),
                "no closing row for a row that never landed"
            );
            recorder.write_failed_row(&sub.intent, error.code());
            assert_eq!(
                fx.audit_kinds(),
                ["value_action_failed"],
                "the writer accepts the next row"
            );
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn authorized_branch_hashes_grant_entries() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-grant-entries", NOW);
            let sub = submission();
            let (id, mut authorization) = grant(&fx, &sub, &holds(&fx, 100), "approval-1");
            let recorder = authorized_recorder(&fx, &authorization);
            authorization.payload.entries = holds(&fx, 101);
            assert_eq!(
                refused(
                    recorder
                        .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                ),
                CheckedPrecondition::EntriesDigest
            );
            assert!(fx.is_open(id));
            assert_eq!(reservations(&fx), 0);
            assert!(receipt(&fx, &sub.intent).is_none());
        }

        /// A recorder built from an authorization writes the policy
        /// provenance it carries into the pending row its consume appends.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn authorized_pending_row_carries_the_provenance() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("authorized-provenance", NOW);
            let sub = submission();
            let (_, authorization) = grant(&fx, &sub, &holds(&fx, 100), "approval-1");
            let recorder =
                authorized_recorder(&fx, &authorization).with_provenance(test_provenance());
            recorder
                .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                .unwrap();
            let pending: Vec<serde_json::Value> =
                std::fs::read_to_string(&fx.profile.audit_log_path)
                    .unwrap()
                    .lines()
                    .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                    .filter(|row| row["kind"] == "value_action_pending")
                    .collect();
            assert_eq!(pending.len(), 1, "{pending:?}");
            assert_row_carries_test_provenance(&pending[0]);
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn authorized_recorder_retains_minted_exposure() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for success in [true, false] {
                let fx = LedgerFixture::new("authorized-settle", NOW);
                let sub = submission();
                let (_, authorization) = grant(&fx, &sub, &holds(&fx, 100), "approval-1");
                let recorder = authorized_recorder(&fx, &authorization);
                assert!(!recorder.window_entries.is_empty());
                assert_eq!(recorder.window_entries, authorization.entries());
                recorder
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                    .unwrap();
                let outcome = if success {
                    SubmissionOutcome::Success {
                        ledger: Some(100),
                        created_at: Some(i64::try_from(NOW / 1000).unwrap()),
                    }
                } else {
                    SubmissionOutcome::Rejected {
                        code: "transaction.failed".into(),
                        error: "refused".into(),
                        sequence_unused: true,
                    }
                };
                recorder.outcome(&sub.intent, &outcome).await;
                assert_eq!(reservations(&fx), 1);
                let bytes = std::fs::read(fx.dir.path().join("state.window")).unwrap();
                let wire: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
                assert_eq!(wire["entries"].as_array().map_or(0, Vec::len), 1);
            }
        }

        /// A reported refusal retains converted exposure, leaves the authorization
        /// used and the audit row pending, and tombstones the consumed approval.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn a_reported_rejection_retains_the_converted_rows() {
            use stellar_agent_core::approval::{
                ApprovalKind, ConsumedOutcome, PendingApprovalStore,
            };
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("authorized-rejected", NOW);
            let sub = submission();
            let (approvals_dir, approval_path, nonce) = insert_pending_approval(
                fx.dir.path(),
                &fx.name,
                &sub.intent.source,
                b"authorized-rejected-envelope",
            );
            let (id, authorization) = grant(&fx, &sub, &holds(&fx, 100), "approval-1");
            let recorder = WalletSubmissionRecorder::new_authorized(
                &fx.profile,
                fx.name.clone(),
                "stellar_pay_commit",
                Some("stellar:mainnet".into()),
                PolicyDecision::RequireApproval,
                vec![],
                &authorization,
                fx.receipts.clone(),
                fx.window.clone(),
                Some(Arc::clone(&fx.writer)),
                None,
                "request",
                NOW,
            )
            .with_approval(Some(ApprovalTombstone {
                store_dir: approvals_dir,
                profile_name: fx.name.clone(),
                approval_nonce: nonce.clone(),
            }));
            recorder
                .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                .unwrap();
            assert_eq!(reservations(&fx), 1);
            assert!(
                fx.receipts
                    .find_by_approval_nonce(&nonce)
                    .unwrap()
                    .is_some()
            );
            recorder
                .outcome(
                    &sub.intent,
                    &SubmissionOutcome::Rejected {
                        code: "transaction.failed".into(),
                        error: "refused".into(),
                        sequence_unused: true,
                    },
                )
                .await;
            assert_eq!(reservations(&fx), 1);
            let bytes = std::fs::read(fx.dir.path().join("state.window")).unwrap();
            let wire: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
            assert!(
                wire["entries"]
                    .as_array()
                    .is_some_and(|entries| entries.len() == 1),
                "exposed records retain capacity: {wire}"
            );
            assert!(!fx.is_open(id), "the used authorization is not reopened");
            let stored = fx
                .receipts
                .find_by_approval_nonce(&nonce)
                .unwrap()
                .expect("the exposed receipt retains its approval binding");
            assert!(
                stored.approval_consumed,
                "rejected outcome must acknowledge approval consumption on the receipt"
            );
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(
                matches!(
                    &inbox.get(&nonce).unwrap().kind,
                    ApprovalKind::Consumed {
                        tx_hash,
                        outcome: ConsumedOutcome::Unknown,
                        ..
                    } if tx_hash == &sub.intent.tx_hash
                ),
                "rejected outcome must tombstone the pending approval with the transaction hash"
            );
            assert_eq!(fx.audit_kinds(), ["value_action_pending"]);
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn used_authorization_is_not_consumed_twice() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for has_holds in [true, false] {
                let fx = LedgerFixture::new("used-once", NOW);
                let sub = submission();
                let entries = if has_holds { holds(&fx, 100) } else { vec![] };
                let (_, authorization) = grant(&fx, &sub, &entries, "approval-1");
                let id = authorization.id();
                let tx_hash = decode_intent_hash(&sub.intent.tx_hash).unwrap();
                let expect = authorization.consume_expect(&RecomputedFacts {
                    content_digest: crate::checked::digest::content_digest(
                        AuthorizationDomain::Transaction,
                        &tx_hash,
                    ),
                    entries_digest: crate::checked::digest::entries_digest(authorization.entries()),
                    audit: covered_audit_facts(tip_facts(&fx.writer)).unwrap(),
                });
                let mut binding = SubmissionBinding {
                    destinations: Default::default(),
                    chain_scope: Some(crate::policy_state::ChainScope::for_chain(
                        stellar_agent_core::profile::caip2::Caip2::Mainnet,
                    )),
                    fee_bump: None,
                    envelope_hash: decode_intent_hash(&sub.intent.envelope_hash).unwrap(),
                    tx_hash,
                    source: sub.intent.source.clone(),
                    sequence: sub.intent.sequence,
                    max_time: sub.intent.max_time,
                    pending_since_ms: NOW,
                    submission_ledger: sub.intent.submission_ledger,
                    submission_anchor: None,
                };
                let recorder = authorized_recorder(&fx, &authorization);
                recorder
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                    .unwrap();
                let before = std::fs::read(fx.dir.path().join("state.window")).unwrap();
                let error = fx
                    .window
                    .consume_authorization(
                        &fx.profile,
                        id,
                        &expect,
                        &ConsumptionBinding::Transaction(binding.clone()),
                    )
                    .unwrap_err();
                assert!(
                    matches!(
                        (&error, has_holds),
                        (WindowStoreError::DuplicateReservation, true)
                            | (WindowStoreError::DuplicateConsumption, false)
                    ),
                    "{error:?}"
                );
                binding.envelope_hash = [9; 32];
                assert!(matches!(
                    fx.window.consume_authorization(
                        &fx.profile,
                        id,
                        &expect,
                        &ConsumptionBinding::Transaction(binding)
                    ),
                    Err(WindowStoreError::AuthorizationRefused {
                        precondition: CheckedPrecondition::NotOpen
                    })
                ));
                assert_eq!(
                    std::fs::read(fx.dir.path().join("state.window")).unwrap(),
                    before
                );
                fx.assert_used_without_holds(id);
            }
        }

        /// The audit facts of a writer over another log are refused.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn audit_facts_of_another_log_are_refused() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-other-log", NOW);
            let sub = submission();
            let holds = holds(&fx, 100);
            let (id, authorization) = grant(&fx, &sub, &holds, "approval-1");
            let (other, _anchors) = keyed_writer(&fx.dir.path().join("other.jsonl"));

            assert_eq!(
                refused(
                    fx.recorder(holds, Some(other))
                        .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                ),
                CheckedPrecondition::AuditLogPath
            );
            assert!(fx.is_open(id));
            assert_eq!(reservations(&fx), 0);
        }

        /// An authorization whose audit proof names another segment of the
        /// log than the recorder's writer is refused.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn audit_facts_of_another_segment_are_refused() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("consume-other-segment", NOW);
            let sub = submission();
            let holds = holds(&fx, 100);
            let mut facts = tip_facts(&fx.writer);
            facts.segment_start_hash[0] ^= 0x01;
            let authorization =
                fx.mint_with_facts(sub.binding.clone(), &holds, None, "approval-1", facts);
            let id = authorization.id();

            assert_eq!(
                refused(
                    fx.recorder(holds, Some(Arc::clone(&fx.writer)))
                        .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                ),
                CheckedPrecondition::AuditSegment
            );
            assert!(fx.is_open(id));
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn exposed_outcome_and_refusal_end_operation_as_sent_outcome_unknown() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

            // 1. NotSent outcome on an exposed envelope ends operation as sent_outcome_unknown.
            {
                let fx = LedgerFixture::new("exposed-op-not-sent", NOW);
                let sub = submission();
                let entries = holds(&fx, 100);
                let (attempt, authorization) =
                    fx.linked_attempt(sub.binding.clone(), &entries, "op-exposed-not-sent");
                let recorder = fx
                    .recorder(entries, Some(Arc::clone(&fx.writer)))
                    .with_operation(Some(attempt));
                recorder
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                    .unwrap();
                recorder.mark_exposed(&sub.intent.envelope_hash, &sub.intent.tx_hash);
                recorder
                    .outcome(
                        &sub.intent,
                        &SubmissionOutcome::NotSent {
                            code: "network.rpc_timeout".to_owned(),
                            error: "past send-by".to_owned(),
                        },
                    )
                    .await;
                assert_eq!(
                    fx.operation_record(attempt)["state"],
                    "sent_outcome_unknown"
                );
            }

            // 2. retain_exposed_refusal ends operation as sent_outcome_unknown.
            {
                let fx = LedgerFixture::new("exposed-op-retain", NOW);
                let sub = submission();
                let entries = holds(&fx, 100);
                let (attempt, authorization) =
                    fx.linked_attempt(sub.binding.clone(), &entries, "op-exposed-retain");
                let recorder = fx
                    .recorder(entries, Some(Arc::clone(&fx.writer)))
                    .with_operation(Some(attempt));
                recorder
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                    .unwrap();
                recorder.retain_exposed_refusal(&sub.intent, None);
                assert_eq!(
                    fx.operation_record(attempt)["state"],
                    "sent_outcome_unknown"
                );
            }

            // 3. mark_submitted error when exposed ends operation as sent_outcome_unknown.
            {
                struct ResetMark;
                impl Drop for ResetMark {
                    fn drop(&mut self) {
                        TEST_FAIL_MARK_SUBMITTED.set(false);
                    }
                }
                let fx = LedgerFixture::new("exposed-op-mark-fail", NOW);
                let sub = submission();
                let (attempt, authorization) =
                    fx.linked_attempt(sub.binding.clone(), &[], "op-exposed-mark-fail");
                let first = fx
                    .recorder(vec![], Some(Arc::clone(&fx.writer)))
                    .with_operation(Some(attempt));
                first
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                    .unwrap();
                let fresh_receipts =
                    ReceiptStore::open_at(&fx.dir.path().join("r2"), &fx.name).unwrap();
                let approvals_dir = fx.dir.path().join("approvals");
                let approval_path = approvals_dir.join(format!("{}.toml", fx.name));
                let approval_entry =
                    stellar_agent_core::approval::PendingApproval::new_payment_pending(
                        "b64xdr".to_owned(),
                        b"exposed-op-mark-envelope",
                        format!("{}", stellar_strkey::ed25519::PublicKey([0x2c; 32])),
                        1_000_000,
                        "XLM".to_owned(),
                        None,
                        100,
                        1,
                        "1000".to_owned(),
                        600_000,
                    )
                    .unwrap();
                let nonce = approval_entry.approval_nonce.clone();
                {
                    let mut inbox = stellar_agent_core::approval::PendingApprovalStore::open(
                        approval_path.clone(),
                    )
                    .unwrap();
                    let created = approval_entry.created_at_unix_ms;
                    inbox.insert(approval_entry, created).unwrap();
                }
                let second = WalletSubmissionRecorder::new(
                    &fx.profile,
                    fx.name.clone(),
                    "stellar_pay_commit",
                    Some("stellar:mainnet".to_owned()),
                    PolicyDecision::Allow,
                    vec![],
                    vec![],
                    fresh_receipts.clone(),
                    fx.window.clone(),
                    Some(Arc::clone(&fx.writer)),
                    None,
                    "request",
                    NOW,
                )
                .with_operation(Some(attempt))
                .with_approval(Some(ApprovalTombstone {
                    store_dir: approvals_dir.clone(),
                    profile_name: fx.name.clone(),
                    approval_nonce: nonce.clone(),
                }))
                .with_deferred_approval(true);
                {
                    let _reset = ResetMark;
                    TEST_FAIL_MARK_SUBMITTED.set(true);
                    let err = second
                        .pre_send_inner(
                            &sub.intent,
                            AccountingAction::Reserve {
                                linked: None,
                                exposed: true,
                            },
                        )
                        .unwrap_err()
                        .report("test");
                    assert_eq!(err.code(), "submission.record_unavailable");
                }
                assert_eq!(
                    fx.operation_record(attempt)["state"],
                    "sent_outcome_unknown"
                );
                // Cross-process repair of an unmarked receipt recognizes operation
                // exposure when no reservation or signed intent holds the envelope.
                assert!(
                    !fx.window
                        .holds_reservation(&fx.profile, &sub.intent.envelope_hash)
                        .unwrap()
                );
                assert!(
                    fresh_receipts
                        .get(&sub.intent.envelope_hash)
                        .unwrap()
                        .unwrap()
                        .submitted
                );
                let unmarked_receipts =
                    ReceiptStore::open_at(&fx.dir.path().join("r3"), &fx.name).unwrap();
                unmarked_receipts
                    .begin_submission_with_approval(
                        stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                        &sub.intent.envelope_hash,
                        &sub.intent.tx_hash,
                        &sub.intent.source,
                        sub.intent.sequence,
                        sub.intent.max_time,
                        sub.intent.submission_ledger,
                        Some(&nonce),
                    )
                    .unwrap();
                // An operator's clear leaves the exposure to be recorded.
                unmarked_receipts
                    .clear_by_operator(&sub.intent.envelope_hash)
                    .unwrap();
                repair_approval_consumption(
                    &unmarked_receipts,
                    &sub.intent.envelope_hash,
                    &approvals_dir,
                    &fx.name,
                    Some((&fx.window, &fx.profile)),
                )
                .unwrap();
                let receipt = unmarked_receipts
                    .get(&sub.intent.envelope_hash)
                    .unwrap()
                    .unwrap();
                assert_eq!(receipt.status, ReceiptStatus::ClearedByOperator);
                assert!(receipt.submitted);
                assert!(receipt.approval_consumed);
                let inbox = stellar_agent_core::approval::PendingApprovalStore::open(approval_path)
                    .unwrap();
                assert!(matches!(
                    &inbox.get(&nonce).unwrap().kind,
                    stellar_agent_core::approval::ApprovalKind::Consumed {
                        tx_hash,
                        outcome: stellar_agent_core::approval::ConsumedOutcome::Unknown,
                        ..
                    } if tx_hash == &sub.intent.tx_hash
                ));
            }

            // 4. claim_receipt error when exposed ends operation as sent_outcome_unknown.
            {
                let fx = LedgerFixture::new("exposed-op-claim-fail", NOW);
                let sub = submission();
                let (attempt, authorization) =
                    fx.linked_attempt(sub.binding.clone(), &[], "op-exposed-claim-fail");
                let first = fx
                    .recorder(vec![], Some(Arc::clone(&fx.writer)))
                    .with_operation(Some(attempt));
                first
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                    .unwrap();
                let second = WalletSubmissionRecorder::new(
                    &fx.profile,
                    fx.name.clone(),
                    "stellar_pay_commit",
                    Some("stellar:mainnet".to_owned()),
                    PolicyDecision::Allow,
                    vec![],
                    vec![],
                    fx.receipts.clone(),
                    fx.window.clone(),
                    Some(Arc::clone(&fx.writer)),
                    None,
                    "request",
                    NOW,
                )
                .with_operation(Some(attempt));
                let err = second
                    .pre_send_inner(
                        &sub.intent,
                        AccountingAction::Reserve {
                            linked: None,
                            exposed: true,
                        },
                    )
                    .unwrap_err()
                    .report("test");
                assert_eq!(err.code(), "submission.tx_already_submitted");
                assert_eq!(
                    fx.operation_record(attempt)["state"],
                    "sent_outcome_unknown"
                );
            }
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn unexposed_operation_attempt_repair_leaves_receipt_abandonable() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            use stellar_agent_core::approval::{ApprovalKind, PendingApprovalStore};

            for (label, end_not_sent) in [("sending-attempt", false), ("not-sent-attempt", true)] {
                let fx = LedgerFixture::new(label, NOW);
                let sub = submission();
                let (attempt, authorization) =
                    fx.linked_attempt(sub.binding.clone(), &[], &format!("op-{label}"));
                let first = fx
                    .recorder(vec![], Some(Arc::clone(&fx.writer)))
                    .with_operation(Some(attempt));
                first
                    .consume_for_submission(&sub.intent, MainnetSubmitGrant::Tx(authorization))
                    .unwrap();
                if end_not_sent {
                    seed_legacy_not_sent(&fx, attempt, &first, &sub.intent);
                    assert_eq!(fx.operation_record(attempt)["state"], "not_sent", "{label}");
                } else {
                    assert_eq!(fx.operation_record(attempt)["state"], "sending", "{label}");
                }
                let fresh_receipts =
                    ReceiptStore::open_at(&fx.dir.path().join("r2"), &fx.name).unwrap();
                let (approvals_dir, approval_path, nonce) = insert_pending_approval(
                    fx.dir.path(),
                    &fx.name,
                    &sub.intent.source,
                    b"unexposed-op-envelope",
                );
                fresh_receipts
                    .begin_submission_with_approval(
                        stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                        &sub.intent.envelope_hash,
                        &sub.intent.tx_hash,
                        &sub.intent.source,
                        sub.intent.sequence,
                        sub.intent.max_time,
                        sub.intent.submission_ledger,
                        Some(&nonce),
                    )
                    .unwrap();

                repair_approval_consumption(
                    &fresh_receipts,
                    &sub.intent.envelope_hash,
                    &approvals_dir,
                    &fx.name,
                    Some((&fx.window, &fx.profile)),
                )
                .unwrap();

                let receipt = fresh_receipts
                    .get(&sub.intent.envelope_hash)
                    .unwrap()
                    .unwrap();
                assert!(!receipt.submitted, "{label}");
                assert!(!receipt.approval_consumed, "{label}");
                let inbox = PendingApprovalStore::open(approval_path).unwrap();
                assert!(
                    matches!(
                        inbox.get(&nonce).unwrap().kind,
                        ApprovalKind::PaymentSimulated { .. }
                    ),
                    "{label}"
                );
                fresh_receipts
                    .abandon_pre_submit(&sub.intent.envelope_hash)
                    .unwrap();
                assert!(
                    fresh_receipts
                        .get(&sub.intent.envelope_hash)
                        .unwrap()
                        .is_none(),
                    "{label}"
                );
            }
        }

        fn seed_legacy_not_sent(
            fx: &LedgerFixture,
            attempt: OperationAttempt,
            recorder: &WalletSubmissionRecorder<'_>,
            intent: &SubmissionIntent,
        ) {
            let mut guard = fx.writer.lock().unwrap();
            OperationRecorder::new(&fx.window, &fx.profile, &mut *guard, "request")
                .seed_legacy_not_sent(attempt.operation_id, attempt.attempt_index)
                .unwrap();
            drop(guard);
            recorder.close_unsent_records(
                intent,
                UnwoundAfter::Reservation,
                "network.rpc_timeout",
                None,
            );
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn submitted_not_sent_attempt_repair_leaves_approval_unconsumed_and_abandonable() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            use stellar_agent_core::approval::{ApprovalKind, PendingApprovalStore};

            let fx = LedgerFixture::new("submitted-not-sent-repair", NOW);
            let sub = submission();
            let (approvals_dir, approval_path, nonce) = insert_pending_approval(
                fx.dir.path(),
                &fx.name,
                &sub.intent.source,
                b"submitted-not-sent-envelope",
            );
            let entries = holds(&fx, 100);
            let (attempt, authorization) =
                fx.linked_attempt(sub.binding.clone(), &entries, "op-submitted-not-sent");
            let recorder = fx
                .recorder(entries, Some(Arc::clone(&fx.writer)))
                .with_operation(Some(attempt))
                .with_approval(Some(ApprovalTombstone {
                    store_dir: approvals_dir.clone(),
                    profile_name: fx.name.clone(),
                    approval_nonce: nonce.clone(),
                }));
            recorder
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                .await
                .unwrap();

            seed_legacy_not_sent(&fx, attempt, &recorder, &sub.intent);

            assert_eq!(fx.operation_record(attempt)["state"], "not_sent");
            assert_eq!(
                fx.operation_record(attempt)["attempts"][0]["outcome"],
                "not_sent"
            );
            let before = fx.receipts.get(&sub.intent.envelope_hash).unwrap().unwrap();
            assert!(before.submitted);
            assert!(!before.approval_consumed);

            repair_approval_consumption(
                &fx.receipts,
                &sub.intent.envelope_hash,
                &approvals_dir,
                &fx.name,
                Some((&fx.window, &fx.profile)),
            )
            .unwrap();

            let after = fx.receipts.get(&sub.intent.envelope_hash).unwrap().unwrap();
            assert!(after.submitted);
            assert!(!after.approval_consumed);
            let inbox = PendingApprovalStore::open(approval_path).unwrap();
            assert!(matches!(
                inbox.get(&nonce).unwrap().kind,
                ApprovalKind::PaymentSimulated { .. }
            ));

            fx.receipts
                .abandon_unsent(&sub.intent.envelope_hash)
                .unwrap();
            assert!(
                fx.receipts
                    .get(&sub.intent.envelope_hash)
                    .unwrap()
                    .is_none()
            );
        }

        struct SubmittedRepairFixture {
            fx: LedgerFixture,
            approvals_dir: std::path::PathBuf,
            approval_path: std::path::PathBuf,
            nonce: String,
            _storage_home: stellar_agent_test_support::StellarAgentHomeGuard,
            _storage_sandbox: stellar_agent_test_support::sandbox::StateSandbox,
        }

        impl SubmittedRepairFixture {
            fn new(label: &str, envelope_bytes: &[u8]) -> Self {
                let storage_sandbox =
                    stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                let storage_home =
                    stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
                let fx = LedgerFixture::new(label, NOW);
                let source = fixtures::account(fixtures::SIGNER_SEED);
                let (approvals_dir, approval_path, nonce) =
                    insert_pending_approval(fx.dir.path(), &fx.name, &source, envelope_bytes);
                Self {
                    fx,
                    approvals_dir,
                    approval_path,
                    nonce,
                    _storage_home: storage_home,
                    _storage_sandbox: storage_sandbox,
                }
            }

            fn recorder(&self, attempt: Option<OperationAttempt>) -> WalletSubmissionRecorder<'_> {
                self.fx
                    .recorder(vec![], Some(Arc::clone(&self.fx.writer)))
                    .with_operation(attempt)
                    .with_approval(Some(ApprovalTombstone {
                        store_dir: self.approvals_dir.clone(),
                        profile_name: self.fx.name.clone(),
                        approval_nonce: self.nonce.clone(),
                    }))
            }

            fn repair(&self, envelope_hash: &str) {
                repair_approval_consumption(
                    &self.fx.receipts,
                    envelope_hash,
                    &self.approvals_dir,
                    &self.fx.name,
                    Some((&self.fx.window, &self.fx.profile)),
                )
                .unwrap();
            }

            fn assert_approval_consumed_unknown(&self, expected_tx_hash: &str) {
                use stellar_agent_core::approval::{
                    ApprovalKind, ConsumedOutcome, PendingApprovalStore,
                };
                let inbox = PendingApprovalStore::open(self.approval_path.clone()).unwrap();
                assert!(matches!(
                    &inbox.get(&self.nonce).unwrap().kind,
                    ApprovalKind::Consumed {
                        tx_hash,
                        outcome: ConsumedOutcome::Unknown,
                        ..
                    } if tx_hash == expected_tx_hash
                ));
            }

            async fn setup_sibling(
                &self,
                primary: &Submission,
                sibling: &Submission,
                sibling_not_sent: bool,
            ) {
                use stellar_agent_core::profile::receipt::{AttemptRef, SequenceReleases};
                struct AllowCarry;
                impl SequenceReleases for AllowCarry {
                    fn sequence_released(&self, _: &AttemptRef) -> bool {
                        true
                    }
                    fn carries_approval(&self, _: &AttemptRef) -> bool {
                        true
                    }
                }
                let (primary_attempt, primary_auth) =
                    self.fx
                        .linked_attempt(primary.binding.clone(), &[], "op-primary-sent");
                let primary_rec = self
                    .recorder(Some(primary_attempt))
                    .with_deferred_approval(true);
                primary_rec
                    .pre_send_authorized(
                        &primary.intent,
                        MainnetSubmitGrant::Tx(primary_auth).into(),
                    )
                    .await
                    .unwrap();
                primary_rec
                    .outcome(
                        &primary.intent,
                        &SubmissionOutcome::TransportAfterSend {
                            error: "lost reply".to_owned(),
                        },
                    )
                    .await;

                assert_mint_duplicate_sequence(&self.fx, primary, &[], &primary.intent.tx_hash);
                let (sibling_attempt, sibling_auth) =
                    self.fx
                        .linked_attempt(sibling.binding.clone(), &[], "op-sibling-attempt");
                self.fx
                    .receipts
                    .begin_submission_releasing(
                        stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                        &sibling.intent.envelope_hash,
                        &sibling.intent.tx_hash,
                        &sibling.intent.source,
                        sibling.intent.sequence,
                        sibling.intent.max_time,
                        sibling.intent.submission_ledger,
                        Some(&self.nonce),
                        &AllowCarry,
                    )
                    .unwrap();
                self.fx
                    .receipts
                    .mark_submitted(&sibling.intent.envelope_hash)
                    .unwrap();
                sibling_auth.header.claim().unwrap();
                let mut guard = self.fx.writer.lock().unwrap();
                let mut ops = crate::policy_state::OperationRecorder::new(
                    &self.fx.window,
                    &self.fx.profile,
                    &mut *guard,
                    "request",
                );
                ops.expose(
                    sibling_attempt.operation_id,
                    sibling_attempt.attempt_index,
                    &ExposureIdentity::Classic {
                        envelope_sha256: decode_intent_hash(&sibling.intent.envelope_hash).unwrap(),
                        tx_hash: decode_intent_hash(&sibling.intent.tx_hash).unwrap(),
                        sequence: sibling.intent.sequence,
                        max_time: sibling.intent.max_time,
                        receipt: sibling.intent.envelope_hash.clone(),
                    },
                    None,
                )
                .unwrap();
                if sibling_not_sent {
                    ops.seed_legacy_not_sent(
                        sibling_attempt.operation_id,
                        sibling_attempt.attempt_index,
                    )
                    .unwrap();
                } else {
                    ops.transition(
                        sibling_attempt.operation_id,
                        Some(sibling_attempt.attempt_index),
                        OperationState::SentOutcomeUnknown,
                        &crate::policy_state::TransitionEvidence {
                            result: Some(crate::policy_state::OperationResult {
                                tx_hash: Some(decode_intent_hash(&sibling.intent.tx_hash).unwrap()),
                                ..crate::policy_state::OperationResult::default()
                            }),
                            ..crate::policy_state::TransitionEvidence::default()
                        },
                    )
                    .unwrap();
                }
            }
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn submitted_repair_retains_ambiguous_sending_outcome() {
            let setup = SubmittedRepairFixture::new(
                "submitted-ambiguous-sending",
                b"submitted-sending-envelope",
            );
            let sub = submission();
            let (attempt, authorization) =
                setup
                    .fx
                    .linked_attempt(sub.binding.clone(), &[], "op-submitted-sending");
            setup
                .recorder(Some(attempt))
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                .await
                .unwrap();
            assert_eq!(setup.fx.operation_record(attempt)["state"], "sending");

            setup.repair(&sub.intent.envelope_hash);

            let after = setup
                .fx
                .receipts
                .get(&sub.intent.envelope_hash)
                .unwrap()
                .unwrap();
            assert!(after.submitted);
            assert!(after.approval_consumed);
            setup.assert_approval_consumed_unknown(&sub.intent.tx_hash);
            setup
                .fx
                .receipts
                .abandon_unsent(&sub.intent.envelope_hash)
                .unwrap();
            assert!(
                setup
                    .fx
                    .receipts
                    .get(&sub.intent.envelope_hash)
                    .unwrap()
                    .is_some()
            );
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn submitted_repair_retains_mixed_not_sent_and_sending_outcomes() {
            let setup = SubmittedRepairFixture::new(
                "submitted-mixed-not-sent-sending",
                b"submitted-mixed-envelope",
            );
            let sub = submission();
            let (first_attempt, first_auth) =
                setup
                    .fx
                    .linked_attempt(sub.binding.clone(), &[], "op-mixed-not-sent");
            let recorder = setup.recorder(Some(first_attempt));
            recorder
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(first_auth).into())
                .await
                .unwrap();
            seed_legacy_not_sent(&setup.fx, first_attempt, &recorder, &sub.intent);
            assert_mint_duplicate_sequence(&setup.fx, &sub, &[], &sub.intent.tx_hash);

            // Load an authenticated legacy v21 snapshot carrying a second open grant
            // for the same pair to test mixed NotSent + Sending repair retention.
            let second_handle = {
                let mut guard = setup.fx.writer.lock().unwrap();
                let opened = crate::policy_state::OperationRecorder::new(
                    &setup.fx.window,
                    &setup.fx.profile,
                    &mut *guard,
                    "request",
                )
                .open(&crate::policy_state::OpenRequest {
                    business_id: Some(
                        crate::policy_state::BusinessId::parse("op-mixed-sending").unwrap(),
                    ),
                    tool: crate::policy_state::OperationTool::CliPay,
                    kind: crate::policy_state::OperationKind::Pay,
                    intent: crate::policy_state::IntentSlot::Envelope {
                        unsigned_envelope_sha256: match sub.binding {
                            DomainBinding::Transaction {
                                unsigned_envelope_sha256,
                                ..
                            } => unsigned_envelope_sha256,
                            _ => unreachable!(),
                        },
                        intent_digest: [9; 32],
                        max_time: sub.intent.max_time,
                    },
                    envelope_xdr: Some(fixtures::unsigned_envelope().envelope_xdr().to_owned()),
                    prepared_decision: None,
                    rule_ttl_ms: None,
                })
                .unwrap();
                let crate::policy_state::OpenOutcome::New(handle) = opened else {
                    unreachable!()
                };
                handle
            };
            let second_link = crate::operation_entry::next_attempt_link(&second_handle);
            let second_auth =
                setup
                    .fx
                    .seed_legacy_v21_grant(sub.binding.clone(), &[], None, Some(second_link));
            let second_attempt = crate::operation_entry::begin_classic_attempt(
                &setup.fx.window,
                &setup.fx.profile,
                &setup.fx.writer,
                "request",
                &second_handle,
                fixtures::unsigned_envelope().envelope_xdr(),
            )
            .unwrap();
            second_auth.header.claim().unwrap();
            {
                let mut guard = setup.fx.writer.lock().unwrap();
                crate::policy_state::OperationRecorder::new(
                    &setup.fx.window,
                    &setup.fx.profile,
                    &mut *guard,
                    "request",
                )
                .expose(
                    second_attempt.operation_id,
                    second_attempt.attempt_index,
                    &ExposureIdentity::Classic {
                        envelope_sha256: decode_intent_hash(&sub.intent.envelope_hash).unwrap(),
                        tx_hash: decode_intent_hash(&sub.intent.tx_hash).unwrap(),
                        sequence: sub.intent.sequence,
                        max_time: sub.intent.max_time,
                        receipt: sub.intent.envelope_hash.clone(),
                    },
                    None,
                )
                .unwrap();
            }

            setup.repair(&sub.intent.envelope_hash);

            let after = setup
                .fx
                .receipts
                .get(&sub.intent.envelope_hash)
                .unwrap()
                .unwrap();
            assert!(after.approval_consumed);
            setup.assert_approval_consumed_unknown(&sub.intent.tx_hash);
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn submitted_repair_retains_bound_signed_intent_over_not_sent() {
            use stellar_agent_core::policy::v1::criteria::state_store::{
                StateKey, WindowEntry, WindowLimit,
            };
            use stellar_agent_core::policy::v1::{CheckedSizing, SizingBasis};
            use stellar_agent_core::profile::caip2::Caip2;
            use stellar_xdr::{
                ContractId, Hash, HostFunction, InvokeContractArgs, InvokeHostFunctionOp, Limits,
                Memo, MuxedAccount, Operation, OperationBody, Preconditions, ScAddress, ScSymbol,
                SequenceNumber, Transaction, TransactionEnvelope, TransactionExt,
                TransactionV1Envelope, Uint256, WriteXdr as _,
            };

            let host = HostFunction::InvokeContract(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([2; 32]))),
                function_name: ScSymbol::try_from("call").unwrap(),
                args: Default::default(),
            });
            let source = fixtures::account(fixtures::SIGNER_SEED);
            let invoke_envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
                tx: Transaction {
                    source_account: MuxedAccount::Ed25519(Uint256(fixtures::public_key(
                        fixtures::SIGNER_SEED,
                    ))),
                    fee: 100,
                    seq_num: SequenceNumber(fixtures::SEQUENCE),
                    cond: Preconditions::None,
                    memo: Memo::None,
                    operations: vec![Operation {
                        source_account: None,
                        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                            host_function: host.clone(),
                            auth: Default::default(),
                        }),
                    }]
                    .try_into()
                    .unwrap(),
                    ext: TransactionExt::V0,
                },
                signatures: Default::default(),
            });
            let invoke_xdr = invoke_envelope.to_xdr_base64(Limits::none()).unwrap();
            let facts = crate::BindFacts::from_envelope(
                &invoke_envelope,
                Caip2::Mainnet.network_passphrase(),
            )
            .unwrap();
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Mainnet),
                envelope_hash: facts.envelope_hash.clone(),
                tx_hash: facts.tx_hash.clone(),
                source: source.clone(),
                sequence: fixtures::SEQUENCE,
                max_time: 0,
                submission_ledger: 123,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };
            let setup = SubmittedRepairFixture::new(
                "submitted-not-sent-bound-intent",
                b"submitted-bound-intent-envelope",
            );
            let handle = {
                let mut guard = setup.fx.writer.lock().unwrap();
                let opened = crate::policy_state::OperationRecorder::new(
                    &setup.fx.window,
                    &setup.fx.profile,
                    &mut *guard,
                    "request",
                )
                .open(&crate::policy_state::OpenRequest {
                    business_id: Some(
                        crate::policy_state::BusinessId::parse("op-not-sent-bound-intent").unwrap(),
                    ),
                    tool: crate::policy_state::OperationTool::CliPay,
                    kind: crate::policy_state::OperationKind::Pay,
                    intent: crate::policy_state::IntentSlot::Envelope {
                        unsigned_envelope_sha256: crate::operation_entry::unsigned_envelope_sha256(
                            &invoke_xdr,
                        ),
                        intent_digest: [9; 32],
                        max_time: 0,
                    },
                    envelope_xdr: Some(invoke_xdr.clone()),
                    prepared_decision: None,
                    rule_ttl_ms: None,
                })
                .unwrap();
                let crate::policy_state::OpenOutcome::New(handle) = opened else {
                    unreachable!()
                };
                handle
            };
            let binding = fixtures::tx_binding(&invoke_xdr, &facts.tx_hash);
            let link = crate::operation_entry::next_attempt_link(&handle);
            let authorization = setup.fx.mint_linked(binding, &[], link);
            let attempt = crate::operation_entry::begin_classic_attempt(
                &setup.fx.window,
                &setup.fx.profile,
                &setup.fx.writer,
                "request",
                &handle,
                &invoke_xdr,
            )
            .unwrap();
            let plan_entries = vec![WindowEntry::new(
                StateKey::new(&setup.fx.name, 1, "native", 60),
                NOW,
                60,
                WindowLimit::Amount {
                    asset: "native".into(),
                    window: "1m".into(),
                    max_stroops: 1_000,
                },
            )];
            let plan = crate::SignedIntentPlan::new(
                Caip2::Mainnet.network_passphrase(),
                &source,
                &source,
                fixtures::SEQUENCE,
                crate::intent_xdr_hash(&host).unwrap(),
                Vec::new(),
                None,
            )
            .unwrap()
            .with_legs(&plan_entries);
            let recorder = setup.recorder(Some(attempt));
            recorder
                .pre_send_authorized(&intent, MainnetSubmitGrant::Tx(authorization).into())
                .await
                .unwrap();
            seed_legacy_not_sent(&setup.fx, attempt, &recorder, &intent);
            assert_eq!(
                setup.fx.operation_record(attempt)["attempts"][0]["outcome"],
                "not_sent"
            );

            let sizing =
                CheckedSizing::for_test(SizingBasis::MeasuredValue, plan_entries.clone()).unwrap();
            let proof = crate::signed_intent::admit_checked(
                &setup.fx.profile,
                &setup.fx.window,
                &sizing,
                &plan,
            )
            .unwrap();
            let exposure = proof.expose();
            setup
                .fx
                .window
                .bind_signed_intent(
                    &setup.fx.profile,
                    exposure.intent_id().unwrap(),
                    &facts,
                    &plan_entries,
                )
                .unwrap();

            setup.repair(&intent.envelope_hash);

            let after = setup
                .fx
                .receipts
                .get(&intent.envelope_hash)
                .unwrap()
                .unwrap();
            assert!(after.submitted);
            assert!(after.approval_consumed);
            setup.assert_approval_consumed_unknown(&intent.tx_hash);
            setup
                .fx
                .receipts
                .abandon_unsent(&intent.envelope_hash)
                .unwrap();
            assert!(
                setup
                    .fx
                    .receipts
                    .get(&intent.envelope_hash)
                    .unwrap()
                    .is_some()
            );
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn submitted_repair_leaves_not_sent_sibling_unacknowledged_and_abandonable() {
            let setup = SubmittedRepairFixture::new("sibling-not-sent", b"sibling-holder-envelope");
            let primary = submission();
            let sibling = distinct_sequence_submission(fixtures::SEQUENCE + 1);
            setup.setup_sibling(&primary, &sibling, true).await;

            setup.repair(&primary.intent.envelope_hash);

            assert!(
                setup
                    .fx
                    .receipts
                    .get(&primary.intent.envelope_hash)
                    .unwrap()
                    .unwrap()
                    .approval_consumed
            );
            let sibling_after = setup
                .fx
                .receipts
                .get(&sibling.intent.envelope_hash)
                .unwrap()
                .unwrap();
            assert!(!sibling_after.approval_consumed);
            setup.assert_approval_consumed_unknown(&primary.intent.tx_hash);
            setup
                .fx
                .receipts
                .abandon_unsent(&sibling.intent.envelope_hash)
                .unwrap();
            assert!(
                setup
                    .fx
                    .receipts
                    .get(&sibling.intent.envelope_hash)
                    .unwrap()
                    .is_none()
            );
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn submitted_repair_acknowledges_sent_sibling_and_retains_it() {
            let setup = SubmittedRepairFixture::new("sibling-sent", b"sibling-holder-envelope");
            let primary = submission();
            let sibling = distinct_sequence_submission(fixtures::SEQUENCE + 1);
            setup.setup_sibling(&primary, &sibling, false).await;

            setup.repair(&primary.intent.envelope_hash);

            assert!(
                setup
                    .fx
                    .receipts
                    .get(&primary.intent.envelope_hash)
                    .unwrap()
                    .unwrap()
                    .approval_consumed
            );
            let sibling_after = setup
                .fx
                .receipts
                .get(&sibling.intent.envelope_hash)
                .unwrap()
                .unwrap();
            assert!(sibling_after.approval_consumed);
            setup.assert_approval_consumed_unknown(&primary.intent.tx_hash);
            setup
                .fx
                .receipts
                .abandon_unsent(&sibling.intent.envelope_hash)
                .unwrap();
            assert!(
                setup
                    .fx
                    .receipts
                    .get(&sibling.intent.envelope_hash)
                    .unwrap()
                    .is_some()
            );
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn submitted_repair_retains_when_window_file_is_absent() {
            let setup = SubmittedRepairFixture::new(
                "submitted-no-window-file",
                b"submitted-unknown-envelope",
            );
            let sub = submission();
            setup
                .fx
                .receipts
                .begin_submission_with_approval(
                    stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                    &sub.intent.envelope_hash,
                    &sub.intent.tx_hash,
                    &sub.intent.source,
                    sub.intent.sequence,
                    sub.intent.max_time,
                    sub.intent.submission_ledger,
                    Some(&setup.nonce),
                )
                .unwrap();
            setup
                .fx
                .receipts
                .mark_submitted(&sub.intent.envelope_hash)
                .unwrap();
            assert!(!setup.fx.window.path().exists());

            setup.repair(&sub.intent.envelope_hash);

            assert!(
                setup
                    .fx
                    .receipts
                    .get(&sub.intent.envelope_hash)
                    .unwrap()
                    .unwrap()
                    .approval_consumed
            );
            setup.assert_approval_consumed_unknown(&sub.intent.tx_hash);
        }

        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn submitted_repair_retains_when_window_has_no_matching_operation() {
            let setup = SubmittedRepairFixture::new(
                "submitted-no-op-window",
                b"submitted-unknown-envelope",
            );
            let sub = submission();
            let (_, authorization) = grant(&setup.fx, &sub, &[], "approval-no-op");
            setup
                .recorder(None)
                .pre_send_authorized(&sub.intent, MainnetSubmitGrant::Tx(authorization).into())
                .await
                .unwrap();

            setup.repair(&sub.intent.envelope_hash);

            assert!(
                setup
                    .fx
                    .receipts
                    .get(&sub.intent.envelope_hash)
                    .unwrap()
                    .unwrap()
                    .approval_consumed
            );
            setup.assert_approval_consumed_unknown(&sub.intent.tx_hash);
        }

        /// Every unresolved receipt status (Pending, Ambiguous, Reorged,
        /// ClearedByOperator, unchecked Success, unchecked Failed) without
        /// checked release evidence blocks a distinct operation at the same
        /// pair through both pre-sign mint and atomic recorder claim routes.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn checked_pair_gate_covers_every_unresolved_receipt() {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let sub_a = submission();
            let sub_b = rebuilt_submission();
            for (label, status) in [
                ("pending", ReceiptStatus::Pending),
                ("ambiguous", ReceiptStatus::Ambiguous),
                ("reorged", ReceiptStatus::Reorged),
                ("cleared", ReceiptStatus::ClearedByOperator),
                ("unchecked-success", ReceiptStatus::Success),
                (
                    "unchecked-failed",
                    ReceiptStatus::Failed {
                        code: "ledger.op_failed".to_owned(),
                    },
                ),
            ] {
                let fx = LedgerFixture::new(&format!("unresolved-receipt-{label}"), NOW);
                fx.receipts
                    .begin_submission(
                        stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                        &sub_a.intent.envelope_hash,
                        &sub_a.intent.tx_hash,
                        &sub_a.intent.source,
                        sub_a.intent.sequence,
                        sub_a.intent.max_time,
                        sub_a.intent.submission_ledger,
                    )
                    .unwrap();
                fx.receipts
                    .mark_submitted(&sub_a.intent.envelope_hash)
                    .unwrap();
                match &status {
                    ReceiptStatus::Pending => {}
                    ReceiptStatus::Reorged => {
                        fx.receipts
                            .finalize(&sub_a.intent.envelope_hash, ReceiptStatus::Success, Some(9))
                            .unwrap();
                        fx.receipts
                            .finalize_reorged(&sub_a.intent.envelope_hash)
                            .unwrap();
                    }
                    ReceiptStatus::ClearedByOperator => {
                        fx.receipts
                            .clear_by_operator(&sub_a.intent.envelope_hash)
                            .unwrap();
                    }
                    other => {
                        fx.receipts
                            .finalize(&sub_a.intent.envelope_hash, other.clone(), Some(9))
                            .unwrap();
                    }
                }
                // 1. Pre-sign mint refuses with DuplicateSequence(A).
                let mint_err = fx
                    .try_mint(sub_b.binding.clone(), &[], None, "unresolved-pair-b")
                    .expect_err(&format!("{label}: mint must refuse unresolved receipt"));
                let expected_a = decode_intent_hash(&sub_a.intent.tx_hash).unwrap();
                assert!(
                    matches!(
                        mint_err,
                        WindowStoreError::DuplicateSequence { tx_hash } if tx_hash == expected_a
                    ),
                    "{label}: {mint_err:?}"
                );
                // 2. The plain recorder also refuses without checked release evidence.
                let plain_err = fx
                    .recorder(vec![], Some(Arc::clone(&fx.writer)))
                    .pre_send(&sub_b.intent)
                    .await
                    .expect_err(&format!("{label}: plain pre_send must refuse"));
                assert_eq!(
                    plain_err.code(),
                    "submission.tx_already_submitted",
                    "{label}"
                );
                assert!(receipt(&fx, &sub_b.intent).is_none(), "{label}");
            }
        }

        /// A distinct sequence on the same source proceeds while an unresolved
        /// same-pair receipt blocks; a real checked pair release admits a fresh
        /// independent operation while preserving exact-envelope replay refusal
        /// and keeping A's outcome unresolved on sequence-only release.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn checked_pair_gate_preserves_replay_and_distinct_pairs() {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let fx = LedgerFixture::new("pair-replay-and-distinct", NOW);
            let sub_a = submission();
            let sub_b = rebuilt_submission();
            let sub_seq2 = distinct_sequence_submission(fixtures::SEQUENCE + 1);
            let holds_a = holds(&fx, 100);
            let (attempt_a, auth_a) =
                fx.linked_attempt(sub_a.binding.clone(), &holds_a, "pair-op-a");
            let recorder_a = fx
                .recorder(holds_a, Some(Arc::clone(&fx.writer)))
                .with_operation(Some(attempt_a));
            recorder_a
                .pre_send_authorized(&sub_a.intent, MainnetSubmitGrant::Tx(auth_a).into())
                .await
                .unwrap();
            recorder_a
                .outcome(
                    &sub_a.intent,
                    &SubmissionOutcome::Timeout {
                        tx_hash: sub_a.intent.tx_hash.clone(),
                    },
                )
                .await;
            fx.receipts
                .finalize(&sub_a.intent.envelope_hash, ReceiptStatus::Ambiguous, None)
                .unwrap();

            // Same pair refuses while Ambiguous without checked release.
            let expected_a = decode_intent_hash(&sub_a.intent.tx_hash).unwrap();
            assert!(matches!(
                fx.try_mint(sub_b.binding.clone(), &[], None, "pair-blocked-b"),
                Err(WindowStoreError::DuplicateSequence { tx_hash }) if tx_hash == expected_a
            ));
            // Distinct sequence on same source still mints and sends!
            let (_id_seq2, auth_seq2) = grant(&fx, &sub_seq2, &[], "pair-distinct-seq2");
            fx.recorder(vec![], Some(Arc::clone(&fx.writer)))
                .pre_send_authorized(&sub_seq2.intent, MainnetSubmitGrant::Tx(auth_seq2).into())
                .await
                .unwrap();
            assert!(receipt(&fx, &sub_seq2.intent).is_some());

            // Commit real checked sequence-only release on attempt A.
            {
                let mut guard = fx.writer.lock().unwrap();
                let mut op_rec = crate::policy_state::OperationRecorder::new(
                    &fx.window,
                    &fx.profile,
                    &mut *guard,
                    "pair-seq-release",
                );
                op_rec
                    .record_evidence(
                        attempt_a.operation_id,
                        attempt_a.attempt_index,
                        &crate::policy_state::operations::EvidenceInput {
                            sequence_released: Some(
                                crate::policy_state::operations::SequenceReleaseInput {
                                    primary_ledger: 300,
                                    witness_ledger: 300,
                                    min_close_time_ms: NOW,
                                },
                            ),
                            ..Default::default()
                        },
                    )
                    .unwrap();
            }
            // A stays SentOutcomeUnknown (sequence release does not settle A).
            assert_eq!(
                fx.operation_record(attempt_a)["state"],
                "sent_outcome_unknown"
            );
            // Fresh independent B at same pair now mints and claims cleanly!
            let (_id_b, auth_b) = grant(&fx, &sub_b, &[], "pair-b-admitted");
            fx.recorder(vec![], Some(Arc::clone(&fx.writer)))
                .pre_send_authorized(&sub_b.intent, MainnetSubmitGrant::Tx(auth_b).into())
                .await
                .unwrap();
            assert!(receipt(&fx, &sub_b.intent).is_some());
            // Exact replay of A still refuses AlreadyPresent (not DuplicateSequence).
            let replay = fx
                .receipts
                .begin_submission(
                    stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                    &sub_a.intent.envelope_hash,
                    &sub_a.intent.tx_hash,
                    &sub_a.intent.source,
                    sub_a.intent.sequence,
                    sub_a.intent.max_time,
                    sub_a.intent.submission_ledger,
                )
                .unwrap();
            assert!(matches!(
                replay,
                stellar_agent_core::profile::receipt::BeginSubmissionOutcome::AlreadyPresent(_)
            ));
        }

        /// Corrupt receipt evidence read during checked mint and storage write
        /// faults during admission or receipt handoff fail closed, leave window
        /// bytes unchanged and keep A intact, and never let `NotSent` after
        /// authorization claim drop exposure. End-to-end zero-signer-read
        /// checks for corrupt receipts and held window locks live in
        /// `stellar_agent_mcp::tools::canonical_commit_tests::mcp_unresolved_pair_refuses_before_signing`.
        #[tokio::test]
        #[serial(clock)]
        #[serial]
        async fn checked_pair_gate_storage_refusal_precedes_signature() {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let fx = LedgerFixture::new("storage-fault-pair-gate", NOW);
            let sub_a = submission();
            let sub_b = rebuilt_submission();
            let holds_a = holds(&fx, 100);
            let (attempt_a, auth_a) =
                fx.linked_attempt(sub_a.binding.clone(), &holds_a, "storage-fault-a");
            fx.recorder(holds_a, Some(Arc::clone(&fx.writer)))
                .with_operation(Some(attempt_a))
                .pre_send_authorized(&sub_a.intent, MainnetSubmitGrant::Tx(auth_a).into())
                .await
                .unwrap();

            // 1. Corrupt receipt file during checked mint -> fail closed before signing!
            let receipt_path = fx.receipts.file_path().unwrap();
            let good_receipts = std::fs::read(&receipt_path).unwrap();
            let window_before = std::fs::read(fx.window.path()).unwrap();
            std::fs::write(&receipt_path, b"{not valid json").unwrap();
            let sub_other = distinct_sequence_submission(fixtures::SEQUENCE + 5);
            let err = fx
                .try_mint(sub_other.binding.clone(), &[], None, "corrupt-receipt-read")
                .expect_err("corrupt receipt store must refuse checked mint fail-closed");
            assert!(
                matches!(
                    err,
                    WindowStoreError::Io { .. } | WindowStoreError::Invalid { .. }
                ),
                "unexpected error: {err:?}"
            );
            assert_eq!(std::fs::read(fx.window.path()).unwrap(), window_before);
            std::fs::write(&receipt_path, &good_receipts).unwrap();
            // A's receipt, attempt and hold remain completely intact.
            assert!(receipt(&fx, &sub_a.intent).is_some());
            assert_eq!(fx.operation_record(attempt_a)["state"], "sending");

            // 2. Admission write fault (held window sidecar lock) refuses before signing.
            let win_lock = stellar_agent_core::policy::state_lock::WindowStoreLock::acquire_for(
                fx.window.path(),
                &fx.profile.policy_window_state_key_id,
            )
            .unwrap();
            let lock_err = fx
                .try_mint(sub_other.binding.clone(), &[], None, "locked-window-write")
                .expect_err("locked window store must refuse admission write");
            assert!(
                matches!(lock_err, WindowStoreError::WriterLocked),
                "expected WriterLocked, got {lock_err:?}"
            );
            drop(win_lock);

            // 3. Handoff fault: receipt lock held during pre_send_authorized after
            //    authorization was claimed leaves claimed auth held (NotSent cannot
            //    prove no exposure once claimed/signed).
            let sub_c = distinct_sequence_submission(fixtures::SEQUENCE + 6);
            let (_id_c, auth_c) = grant(&fx, &sub_c, &holds(&fx, 50), "handoff-fault-c");
            let lock_path = fx.receipts.lock_file_path().unwrap();
            let holder = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(&lock_path)
                .unwrap();
            holder.try_lock().unwrap();
            let handoff_err = fx
                .recorder(holds(&fx, 50), Some(Arc::clone(&fx.writer)))
                .pre_send_authorized(&sub_c.intent, MainnetSubmitGrant::Tx(auth_c).into())
                .await
                .expect_err("locked receipt store must refuse handoff");
            assert_eq!(handoff_err.code(), "submission.record_unavailable");
            drop(holder);
            // Claimed owner C STILL blocks a distinct submission at seq+6!
            let mut sub_c_dup = rebuilt_submission();
            if let DomainBinding::Transaction { sequence, .. } = &mut sub_c_dup.binding {
                *sequence = fixtures::SEQUENCE + 6;
            }
            assert!(matches!(
                fx.try_mint(sub_c_dup.binding, &[], None, "handoff-fault-c-dup"),
                Err(WindowStoreError::DuplicateSequence { .. })
            ));
            let _ = sub_b;
        }
    }
}
