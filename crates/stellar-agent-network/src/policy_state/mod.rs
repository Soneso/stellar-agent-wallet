//! Persisted per-profile policy window-state store.
//!
//! Backs the stateful policy criteria (`per_period_cap`, `rate_limit`,
//! `bundle_per_period_cap`, `bundle_rate_limit`).
//! [`stellar_agent_core::policy::v1::PolicyStateStore`] holds the engine's
//! in-memory history; hydration supplies persisted accounting across process lifetimes.
//!
//! [`PersistedWindowStore`] closes that gap: one HMAC-protected, single-writer
//! JSON file per profile at
//! [`stellar_agent_core::profile::schema::default_policy_window_state_path_for`]
//! (`<state>/stellar-agent/policy/<profile>.window`), shared by every process
//! (MCP server, CLI) that evaluates or records against that profile.
//!
//! # Crate placement
//!
//! This store needs [`crate::keyring::rotate_keyring_secret_32`] and
//! [`crate::keyring::load_hmac_key_32`] to mint and load its HMAC key.
//! Those primitives live in `stellar-agent-network`, which depends on
//! `stellar-agent-core`. The core crate owns the engine-facing in-memory type.
//!
//! # Snapshot evaluation
//!
//! [`PersistedWindowStore::load_into`] hydrates a policy snapshot.
//! Another process can commit after hydration, so admission rereads and
//! verifies durable state under the window lock before reserving capacity.
//!
//! [`PersistedWindowStore::load_into_at`] hydrates at the caller's policy
//! instant. Callers must propagate hydration errors and discard partial state.
//! Hydration can retire an earlier-version snapshot under the lock.
//!
//! # Admission
//!
//! Submission accounting separates evaluation, reservation and settlement.
//!
//! 1. **Evaluation at dispatch.** The policy gate reads this store into the
//!    evaluation's private image and evaluates the call against it, before the
//!    transaction is built and signed.
//! 2. **Reservation under the lock.** Immediately before the send,
//!    [`PersistedWindowStore::record_pending`] takes the store's exclusive
//!    lock, re-reads and verifies the file, and re-applies the governing
//!    criterion's own comparison against what the file holds at that moment.
//!    Time passes between the two steps, and the profile is shared by every
//!    process on the host, so the state the gate read is not necessarily the
//!    state the reservation meets. A batch any bucket can no longer admit is
//!    refused as [`WindowStoreError::PolicyDenied`], carrying the denial the
//!    criterion produces for that condition, and nothing is written. Each
//!    entry carries the limit that governs it
//!    ([`stellar_agent_core::policy::v1::criteria::state_store::WindowLimit`]),
//!    which is policy rather than history and is never persisted.
//! 3. **Settlement and reporting.** A reservation retains its accounting
//!    obligations until checked settlement or an applicable expiry or clear.
//!    Ordinary testnet success records an observation; other endpoint answers
//!    leave it pending. Protected or ambiguous exposure bypasses legacy chain
//!    settlement. See "Reservation settlement" below.
//!
//! Admission is whole-batch: submission entries are written together or not
//! at all. Entries sharing a key count against each other within the batch.
//!
//! Evaluations of the same payment can compose their holds through
//! `crate::checked::holds::size_evaluated_holds`. Each descriptor uses its own
//! evaluated recipient class. Explicit composition retains one debit per
//! complete key and epoch, with the tighter compatible limit. Singleton calls
//! retain repeated criteria. Mint admits the entire vector under its existing
//! window lock; snapshots alone reserve no capacity.
//!
//! # Reservation settlement
//!
//! Exposure counts through the signed execution deadline and each admitted
//! window duration. A reported success uses the later of first local observation
//! and the deadline. Reported chain time remains a report. Missing deadlines
//! retain capacity indefinitely; repeat reports preserve the first observation.
//!
//! Endpoint failure, absence, consumed sequence, and time claims release no
//! capacity and create no definitive failed row. A checked accounting decision
//! binds chain, reservation, generation, and evidence. Conservative expiry
//! records `submission.accounting_expired` with the chain outcome unknown.
//! Accounting expiry creates a durable audit obligation in the same
//! authenticated successor. Delivery verifies retained history, appends at
//! most one event per decision identifier in that history, and commits
//! acknowledgement.
//! An explicit operator clear records acknowledgement before releasing unlinked
//! untimed window entries. Bounded entries preserve their accounting horizon.
//! Classified bound signed-intent window legs keep their ledger-witness horizon
//! after clear; intents without an authenticated purpose or execution bound
//! never close and count indefinitely.
//!
//! A reservation id names one signed envelope. Duplicate admission refuses
//! under the store lock. Independent witness anchors bind the subject, chain,
//! oracle ledger, authority, digest, and local acquisition time. Legacy bare
//! ledgers remain unanchored observations.
//!
//! # Wire format
//!
//! `[32-byte HMAC-SHA256 tag] || [canonical JSON body]` follows
//! [`crate::counterparty::cache`]'s embedded-tag convention.
//! Each profile has one file, so the tag needs no separate discovery.
//! `i128` amounts serialize as decimal strings, preserving precision for
//! readers that represent JSON numbers as `f64`.
//! The body also carries `generation: u64`; see "Anti-rollback" below.
//!
//! Version 5 authenticates a [`ChainScope`] on the snapshot, each pending
//! debit, and each transaction consumption binding. Its canonical chain and
//! passphrase hash identify one accounting authority, including both sides of
//! a prepared commit. Pruning retains that authority even with no live debits.
//!
//! Versions 1 through 4 decode for integrity checks. An existing snapshot is
//! usable only with complete authenticated scope for all retained history and
//! any prepared successor. A missing scope refuses automatic migration,
//! including an empty snapshot with a committed generation. Profile TOML and
//! receipts cannot establish provenance. Only an absent file and absent
//! protected generation establish a new authority.
//! No verb recovers such state; create a profile under a new name.
//!
//! # Integrity
//!
//! HMAC-SHA256 over a context-separation label plus the exact JSON body
//! bytes, keyed by the profile's `policy_window_state_key_id` keyring
//! coordinate ([`stellar_agent_core::profile::schema::KeyringEntryRef::default_policy_window_state_key`]).
//! A mismatched tag, truncated file or unparseable JSON makes
//! [`load_into`](PersistedWindowStore::load_into) return an error.
//! Callers must discard failed hydration rather than evaluate partial history.
//!
//! # Anti-rollback: the generation counter
//!
//! A valid HMAC authenticates bytes but does not establish their recency.
//! The protected generation commitment detects deleted or restored state.
//!
//! A second keyring entry appends `-generation` to the window key's account
//! under the same service. It holds a monotonic generation and SHA-256 body
//! commitment, updated together. Numeric counters remain readable for version
//! 1 and 2 files.
//! A settled debit, recorded by
//! [`record_and_persist`](PersistedWindowStore::record_and_persist) or
//! [`record_authorized`](PersistedWindowStore::record_authorized), commits the
//! trusted state before replacing the file, so a failed write refuses later
//! spends. Pending records, reservation settlement and verified resets write
//! current and candidate snapshots before committing the candidate's generation
//! and digest. A failed write leaves an authenticated, readable store at either
//! crash checkpoint. An abandoned candidate cannot substitute for a different committed
//! body sharing its generation. Readers reject missing, rolled-back, or
//! substituted state. Initialization also commits the counter first and fails
//! closed if its file write fails. Key rotation re-signs the existing body while
//! preserving its trusted commitment.
//!
//! # Concurrency
//!
//! [`stellar_agent_core::policy::state_lock`] owns lock scope and acquisition
//! rules. Store transitions and [`stellar_agent_core::policy::pin`] operations
//! share its entry-scoped guards.
//! Ordinary snapshot reads rely on atomic file replacement to avoid torn
//! writes. [`PersistedWindowStore::load_into`] can acquire the exclusive lock,
//! reread and commit when retiring an earlier-version snapshot.
//!
//! # Retention
//!
//! Confirmed entries older than the largest supported window (`1w` = 604,800 s)
//! are pruned by recording, admission, and rewrite writes; other transitions do not prune. Pending records are retained.
//! Accounting-expiry records are retained until audit acknowledgement and
//! receipt projection both complete. Settled authorization records stay while
//! their approval can still be presented, and a window state reset keeps them.
//!
//! A signed intent counts from its admission before the first signature.
//! Envelope cancellation, unwinding and reconciliation never release it.
//!
//! [`operations`] owns operation and tombstone retention. Unreleased linked
//! authorizations, unresolved pair ownership and owed projections can keep
//! terminal records beyond ordinary retention limits.
//! Removing an authorization with a ledger or close-time release bound raises
//! the window's admissible floors in the same commit.
//!
//! [`approvals`] owns consent-payload and closed-record retention.
//! Reset refuses pending approvals inside their waiting windows and preserves
//! every other approval record.

mod accounting;
pub(crate) use accounting::uncovered_floor_use;
pub use accounting::{
    CheckedFloor, ClassicFloorRequest, FloorRequest, FloorSource, FloorSourceError, PayerView,
    floor_rule_matches, floor_rule_minimum, read_classic_floor, read_floor_source,
    refuse_uncovered_floor, reserve_rule_matches,
};
pub mod approvals;
mod exposure_origin;
pub mod ledger;
pub(crate) mod lock;
mod notices;
pub mod operations;
pub mod recovery;
mod recovery_run;
mod recovery_scan;
mod reset_consent;
pub mod store;

use lock::StateLockError;

pub use approvals::{
    ApprovalRecorder, ApprovalState, ApprovalStatus, ApprovalView, Consent, ConsentPayload,
    ConsentRow, PendingApprovalFacts, RowProvenance, WireApproval,
};
pub use exposure_origin::ExposureOrigin;
pub(crate) use ledger::ClaimExpect;
#[cfg(any(test, feature = "test-helpers"))]
pub use ledger::OpenAuthorization;
pub use ledger::{
    ConsumeExpect, ConsumeReceipt, ConsumptionBinding, DomainBinding, FeeBumpFacts, MintAuthority,
    MintRequest, MintedRecord, NativeReservation, PolicyAuthorityBinding, SubmissionBinding,
    WindowReservation,
};
pub use notices::{CommittedBatch, CommittedTransition};
pub(crate) use operations::ConsumptionExposure;
pub use operations::{
    AgreedOutcome, ApprovalLineage, AttemptAuthorization, AttemptEnvelope, AttemptRequest,
    AttemptStarted, BusinessId, CapacityDetail, ClearForm, CommitBinding, CommitId, CommitTarget,
    CommittedDecision, EndpointCoverage, ExposureIdentity, IntentSlot, LookupOutcome,
    NotIncludedProof, OpenOutcome, OpenRequest, OperationAudit, OperationHandle, OperationId,
    OperationKind, OperationLink, OperationProjection, OperationRecorder, OperationResult,
    OperationState, OperationStatus, OperationTool, OperationView, RecoveryUpdate, SlotKind,
    StatusSelectors, StatusTarget, TransitionEvidence, WindowObservation, X402Intent,
};
pub use operations::{EphemeralOperations, OperationProvenance};
pub use recovery::{
    EndpointPair, RecoveryAction, RecoveryAttemptResult, RecoveryError, RecoveryInclusion,
    RecoveryRefusal, RecoveryReport, RecoveryRequests, RecoveryResult, RecoverySubjectResult,
    RecoverySurface, SubmissionObservation, submission_observation,
};
#[cfg(any(test, feature = "test-helpers"))]
pub use recovery::{recover_outcomes, recover_sequences};
#[cfg(feature = "test-helpers")]
pub use recovery_run::RECOVERY_EXPIRY_MARGIN_SECS;
pub(crate) use recovery_run::recovery_expiry;
pub use recovery_run::{
    RecoveryClass, RecoveryRole, RecoveryRunMethod, RecoveryRunState, RecoveryRunView,
    RecoveryStage, RecoveryStop, RecoveryStopReason,
};
use recovery_run::{RecoveryRunSnapshot, WireRecoveryRun, normalize_recovery_run};
pub use store::{
    AccountingDecision, ChainScope, DeliveryReport, MintOutcome, OwedAccountingExpiries,
    OwnerResetSignature, POLICY_STATE_KEY_FIELD, PersistedWindowStore, RECONCILE_BUDGET,
    RECONCILE_MIN_AGE_MS, ReconcileFailure, ReconcileFailureKind, ReconcileReport,
    RecordedTransaction, ReportedAnswer, ResetConsent, ResetError, ResetOutcome, ResetRecord,
    RotateKeyError, ScheduleTerminal, SettledSubmission, SignedIntentLegView, SignedIntentView,
    StateDefect, StoredKey, SubmissionAnchor, SubmissionHold, TotalUsage, TotalUsageError,
    UnrecordedAnswer, deliver_accounting_expiries, deliver_accounting_expiry,
    drain_accounting_obligations, project_accounting_expiries,
};
pub(crate) use store::{EnvelopeExposure, UnsentReservation};

/// Hex-encoded length of a 32-byte SHA-256 digest (FIPS 180-4).
const SHA256_HEX_LEN: usize = 64;

/// Records authorized external-settlement value before payment signing and
/// propagates every failure to the caller.
///
/// MPP and x402 call this before constructing payment credentials, so an
/// accounting refusal withholds the authorization.
///
/// # Errors
///
/// Returns a typed window-store error when in-memory accounting or durable
/// persistence fails, or the shared window cannot admit the authorization.
pub fn record_authorized_window_state(
    engine: &dyn stellar_agent_core::policy::PolicyEngine,
    tool: &stellar_agent_core::policy::ToolDescriptor,
    profile: &stellar_agent_core::profile::schema::Profile,
    profile_name: &str,
    value: &stellar_agent_core::policy::v1::ValueClass,
) -> Result<(), WindowStoreError> {
    let recorded = engine
        .record_confirmed(tool, profile, value)
        .map_err(|error| WindowStoreError::Invalid {
            detail: format!("policy authorization accounting failed: {error}"),
        })?;
    if recorded.is_empty() {
        return Ok(());
    }
    PersistedWindowStore::for_profile(profile_name)
        .record_authorized(profile, &recorded)
        .map(|_outcome| ())
}

/// Prepares ordered policy accounting and admits every item in one durable batch.
///
/// A preparation failure can leave entries in the engine's own store. A later
/// evaluation reads the durable store first.
///
/// # Errors
/// Returns a typed store error for preparation, admission, or persistence failure.
/// A refused batch persists no new usage.
pub fn record_authorized_window_states(
    engine: &dyn stellar_agent_core::policy::PolicyEngine,
    items: &[(
        stellar_agent_core::policy::ToolDescriptor,
        stellar_agent_core::policy::v1::ValueClass,
    )],
    profile: &stellar_agent_core::profile::schema::Profile,
    profile_name: &str,
) -> Result<(), WindowStoreError> {
    let mut recorded = Vec::new();
    for (tool, value) in items {
        recorded.extend(
            engine
                .record_confirmed(tool, profile, value)
                .map_err(|error| WindowStoreError::Invalid {
                    detail: format!("policy authorization accounting failed: {error}"),
                })?,
        );
    }
    if recorded.is_empty() {
        return Ok(());
    }
    PersistedWindowStore::for_profile(profile_name)
        .record_authorized(profile, &recorded)
        .map(|_outcome| ())
}

/// Error variants for [`PersistedWindowStore`] operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WindowStoreError {
    /// An unresolved transaction owns this source and sequence.
    #[error("an unresolved transaction owns this source and sequence")]
    DuplicateSequence {
        /// The blocking owner's transaction hash.
        tx_hash: [u8; 32],
    },
    /// A signing or binding differs from the admitted authority.
    #[error("the signed intent differs at {field}")]
    IntentBindingMismatch {
        /// The fixed mismatching field.
        field: &'static str,
    },
    /// The window holds signed authority that cannot be reset.
    #[error(
        "the spending window holds signed intents (authorization exposed, submission unknown: {exposed}; bound: {bound}); the reset refuses while any stands.{separator}{explanation}",
        separator = if .explanation.is_empty() { "" } else { " " }
    )]
    SignedIntentLive {
        /// Applicable purpose and endpoint explanations.
        explanation: String,
        /// The number of intents without a bound submission.
        exposed: usize,
        /// The number of intents with a bound submission.
        bound: usize,
    },
    /// The selected network disagrees with authenticated spending state.
    #[error(
        "the profile network disagrees with authenticated spending state. Restore the profile's network, or create a profile under a new name."
    )]
    ChainMismatch,

    /// Retained state has no complete authenticated network provenance.
    #[error(
        "spending state has no complete authenticated network provenance. No verb recovers such state; create a profile under a new name."
    )]
    ChainUnverifiable,

    /// Another process or task holds the exclusive write lock.
    #[error("policy window-state store writer is locked by another process")]
    WriterLocked,

    /// An I/O error occurred reading or writing the store file or lock file.
    #[error("policy window-state store I/O error: {kind:?}")]
    Io {
        /// The underlying I/O error kind.
        kind: std::io::ErrorKind,
    },

    /// The store file is structurally invalid (truncated, missing the
    /// expected HMAC prefix, or not valid JSON).
    #[error("policy window-state store file is invalid: {detail}")]
    Invalid {
        /// Operator-facing detail. MUST NOT include key material.
        detail: String,
    },

    /// The authenticated file was written by a newer build.
    #[error(
        "policy window-state version must be supported by this build; use the build that wrote \
         the file"
    )]
    UnsupportedVersion,

    /// The store file's HMAC tag does not match the recomputed value.
    /// Possible causes include tampering, corruption or a stale key.
    #[error("policy window-state store HMAC mismatch — possible tampering or rotation")]
    HmacMismatch,

    /// The file's generation or body differs from the keyring commitment,
    /// or the file and counter do not both exist.
    /// Deletion or restoration can cause this mismatch.
    /// See the module docs' "Anti-rollback" section.
    ///
    /// For a profile with mainnet protections in either build, this condition,
    /// like every other unverifiable state, refuses as
    /// [`Self::ProtectedStateUnverifiable`] naming its defect instead.
    #[error(
        "policy window-state store generation mismatch, possible deletion or rollback. \
         No verb recovers such state; create a profile under a new name."
    )]
    GenerationMismatch,

    /// The HMAC keyring entry could not be loaded or minted.
    #[error("policy window-state store keyring error: {detail}")]
    Keyring {
        /// Operator-facing detail. MUST NOT include key material.
        detail: String,
    },

    /// The HMAC key's coordinate sits in the owner key namespace, or the
    /// loaded key equals the profile's owner public key. Nothing is minted.
    #[error(
        "policy window-state store key refused (validation.key_matches_owner_public_key): \
         `policy_window_state_key_id` is an owner public key or sits in the owner key namespace"
    )]
    KeyMatchesOwnerPublicKey,

    /// The profile key coordinate names the reserved installation service.
    #[error(
        "`policy_window_state_key_id` names the reserved service `stellar-agent-toolsets` (validation.installation_key_coordinate)"
    )]
    InstallationKeyCoordinate,

    /// The profile key coordinate names a policy pin.
    #[error(
        "`policy_window_state_key_id` names a policy pin; a policy pin changes only through a verified policy load (validation.policy_pin_coordinate)"
    )]
    PolicyPinCoordinate,

    /// A window bucket cannot admit the reservation.
    ///
    /// Produced by [`PersistedWindowStore::record_pending`] when it re-applies
    /// the governing criterion's comparison under the store's lock, against
    /// the state the file holds at that moment, and the batch would take a
    /// bucket past its limit. Nothing is written: the batch is admitted whole
    /// or refused whole.
    ///
    /// `reason` is the denial the criterion itself produces for the same
    /// condition, built from the limit the entry carries, so the surface that
    /// reports it names the gate's own wire code.
    #[error("policy denied this reservation: {}", reason.wire_code())]
    PolicyDenied {
        /// The typed denial, built from the refused entry's limit.
        reason: Box<stellar_agent_core::policy::DenyReason>,
    },

    /// The window state holds an accounting-expiry audit obligation that
    /// delivery has not acknowledged.
    ///
    /// Produced by [`PersistedWindowStore::reset`] before either callback
    /// runs. The successor would erase the obligation, so the reset refuses
    /// until the owed `submission_accounting_expired` event is delivered. The
    /// reset changes no window state.
    #[error(
        "the spending window owes an accounting audit event that is not delivered yet; the \
         reset refuses until it is"
    )]
    AccountingAuditOwed,

    /// The reset names a profile other than the one the profile's owner
    /// coordinate names. The reset changes no window state.
    #[error("the window state reset names a profile other than the one the profile file names")]
    ResetProfileMismatch,

    /// The reset requires the policy owner's signature and presents none.
    #[error("the window state reset requires the policy owner's signature")]
    ResetOwnerRequired,

    /// The enrolled owner cannot be read or decoded under the reset guard.
    #[error("the enrolled owner cannot be read for the window state reset: {0}")]
    ResetOwnerUnreadable(
        /// The classified owner entry failure.
        stellar_agent_core::error::WalletError,
    ),

    /// The reset is signed by a key other than the selected policy owner. The
    /// reset changes no window state.
    #[error("the window state reset signature names an owner other than the selected policy owner")]
    ResetOwnerMismatch {
        /// The owner public key the presented signature names.
        presented: [u8; 32],
        /// The owner public key selected from the pin or enrollment.
        pinned: [u8; 32],
    },

    /// The reset presents an owner signature and no policy pin names an owner.
    /// The reset changes no window state.
    #[error("no policy pin names an owner for this window state store")]
    ResetPinAbsent,

    /// The policy pin cannot be read under the reset's lock. The reset changes
    /// no window state.
    #[error("the policy pin cannot be read for the window state reset: {0}")]
    ResetPinUnreadable(
        /// The pin read failure.
        stellar_agent_core::policy::pin::PinError,
    ),

    /// The enablement nonce cannot be read. The reset changes no
    /// window state.
    #[error("the enablement nonce cannot be read for the window state reset: {0}")]
    ResetEnablementUnreadable(
        /// The nonce read failure.
        stellar_agent_core::error::ValidationError,
    ),

    /// The owner signature does not verify over this reset's statement. The
    /// reset changes no window state.
    #[error("the owner's signature does not verify over this window state reset")]
    ResetSignatureInvalid,

    /// The latest reset already consumes this request id.
    #[error("{0}", stellar_agent_core::policy::PolicyError::ResetConsentReplayed)]
    ResetConsentReplayed,

    /// The file already holds a record under the reservation's id.
    ///
    /// Produced by [`PersistedWindowStore::record_pending`], and by
    /// `PersistedWindowStore::consume_authorizations` for an envelope the
    /// window holds, under the store's lock. The id is the envelope hash,
    /// `SHA-256` over the submitted base64 envelope string, so the window has
    /// already counted that envelope: the submission that wrote the record
    /// settles it. The duplicate is refused
    /// before another reservation can count that spend. Nothing is written.
    #[error("the spending window already holds a reservation for these signed bytes")]
    DuplicateReservation,

    /// An earlier authorization consumed this transaction's envelope hash.
    ///
    /// Produced by `PersistedWindowStore::consume_authorizations` under the
    /// store's lock, even when the earlier authorization had no holds.
    /// Nothing is written.
    #[error("the authorization ledger already consumed these signed bytes")]
    DuplicateConsumption,

    /// A protected authorization transition refused: a precondition of the mint,
    /// the consumption, or the invalidation does not hold. The store file is not written.
    #[error("the authorization ledger refused: {precondition}")]
    AuthorizationRefused {
        /// The broken precondition.
        precondition: crate::checked::CheckedPrecondition,
    },

    /// The store of a protected profile cannot be verified, so neither its
    /// spend history nor its authorizations are known.
    ///
    /// Produced in place of the generic integrity errors for a profile with
    /// mainnet protections in either build. No verb recovers such state; create
    /// a profile under a new name.
    #[error(
        "policy.window_state_unverifiable: the policy window-state of this protected profile \
         cannot be verified ({defect}). No verb recovers such state; create a profile under a new name."
    )]
    ProtectedStateUnverifiable {
        /// The defect found.
        defect: StateDefect,
    },

    /// The business id names a retained operation or tombstone with another
    /// intent digest or slot kind, or an attempt presents an envelope other
    /// than the one its record holds. Nothing is written.
    #[error(
        "operation.business_id_conflict: the business id names a retained operation with \
         another intent"
    )]
    BusinessIdConflict,

    /// A commit presents a business id other than the one its preparation
    /// opened. Nothing is written.
    #[error(
        "operation.business_id_mismatch: the business id differs from the one the \
         preparation opened"
    )]
    BusinessIdMismatch,

    /// A new operation record, its intent or its envelope exceeds an
    /// allowance of the spending window, or an attempt's envelope does.
    /// Nothing is written.
    #[error("operation.capacity: the spending window cannot hold the operation ({detail})")]
    OperationCapacity {
        /// The exceeded limit.
        detail: operations::CapacityDetail,
    },

    /// The operation already has an attempt in progress. Nothing is written.
    #[error("operation.attempt_open: the operation already has an attempt in progress")]
    AttemptOpen,

    /// The operation has made every attempt it may make. Nothing is written.
    #[error("operation.attempt_limit: the operation has made all of its attempts")]
    AttemptLimit,

    /// The reset refuses because an operation has not reached a terminal
    /// state. The reset changes no window state.
    #[error(
        "reset.operations_open: the spending window holds {open} open operation(s); the reset \
         refuses until each ends"
    )]
    OperationsOpen {
        /// The number of operations outside a terminal state.
        open: usize,
    },

    /// Total-budget accounting cannot read the policy pin; the window may be
    /// empty. The window file and its committed counter stay unchanged. A
    /// first write may already have created the window key.
    #[error("total-budget accounting requires a readable policy pin ({detail})")]
    TotalEpochUnavailable {
        /// Why the pin cannot be read.
        detail: String,
    },

    /// A total-budget debit names a policy other than the pinned one. The
    /// window file and its committed counter stay unchanged.
    #[error("the total-budget debit was sized under a policy other than the pinned one")]
    TotalEpochStale,

    /// A total-budget debit names the digest an earlier build's state
    /// retired. The writer's successor is not committed, so the window file
    /// and its committed counter stay unchanged.
    #[error(
        "the spending window cannot account for total-budget debits recorded by an earlier \
         build; sign and install a new policy"
    )]
    TotalEpochRetired,

    /// A mint under policy authority finds the unlisted-recipient allowance
    /// spent. Nothing is written; a per-payment approval covers the payment.
    #[error("the unlisted-recipient allowance is spent; this payment needs a per-payment approval")]
    UnlistedApprovalRequired,

    /// An accounting sum, count, time conversion, or horizon exceeds its representation.
    /// Nothing is written.
    #[error("the policy accounting sum overflows; nothing was recorded")]
    AccountingOverflow,

    /// An accounting contributor or native fee is negative.
    /// Nothing is written.
    #[error("a policy accounting amount or fee is invalid")]
    AccountingInvalid,

    /// The reset refuses while approvals remain inside their waiting windows.
    #[error("reset.approvals_pending: the spending window holds {pending} pending approval(s)")]
    ApprovalsPending {
        /// The number of pending approvals inside their waiting windows.
        pending: usize,
    },

    /// The audit row of an operation step could not be appended. The step
    /// is not committed.
    #[error("audit.append_failed: the operation step's audit row was not appended ({detail})")]
    AuditAppendFailed {
        /// The writer's failure. MUST NOT include key material.
        detail: String,
    },

    /// A successor attempt lacks its predecessor's committed non-inclusion
    /// proof or the projection marker of that decision. Nothing is written.
    #[error("recovery.retry_refused: the operation has no committed and projected non-inclusion")]
    RetryRefused,

    /// An operation record reached a state its rules exclude: an edge
    /// outside the state table, or a commit identifier beyond the record's
    /// allowance. Nothing is written.
    #[error("internal.unexpected_state: {detail}")]
    UnexpectedState {
        /// The broken rule.
        detail: String,
    },

    /// The reset of a verifiable store refuses because an authorization is
    /// still open. The reset changes no window state.
    #[error(
        "the policy window-state holds {open} open authorization(s); the reset refuses \
         until each is used or expires"
    )]
    OpenAuthorizations {
        /// The number of effective open authorizations.
        open: usize,
    },
}

/// The sentence that ends a refusal of state no verb recovers.
const NO_RECOVERY_NOTICE: &str = "No verb recovers such state; create a profile under a new name.";

impl From<StateLockError> for WindowStoreError {
    fn from(error: StateLockError) -> Self {
        match error {
            StateLockError::WriterLocked => Self::WriterLocked,
            StateLockError::Io { kind } => Self::Io { kind },
            _ => Self::Io {
                kind: std::io::ErrorKind::Other,
            },
        }
    }
}

impl WindowStoreError {
    /// The value-free validation refusal for an authenticated scope failure.
    #[must_use]
    pub fn chain_validation_error(&self) -> Option<stellar_agent_core::error::ValidationError> {
        use stellar_agent_core::error::ValidationError;
        match self {
            Self::ChainMismatch => Some(ValidationError::WindowChainMismatch),
            Self::ChainUnverifiable => Some(ValidationError::WindowChainUnverifiable),
            _ => None,
        }
    }

    /// The validation refusal of a total-budget epoch failure, which every
    /// adapter reports under its own `policy.total_epoch_*` code.
    #[must_use]
    pub fn total_epoch_error(&self) -> Option<stellar_agent_core::error::ValidationError> {
        crate::checked::TotalEpochRefusal::from_store(self)
            .map(|refusal| refusal.validation_error())
    }

    /// The wallet refusal an operation store failure names, when it names
    /// one: the business id, capacity, attempt, retry, reset, audit and
    /// state-rule refusals of the operation section, the total-budget epoch
    /// refusals, and the unlisted-recipient accounting refusals.
    #[must_use]
    pub fn operation_error(&self) -> Option<stellar_agent_core::error::WalletError> {
        use stellar_agent_core::error::{InternalError, SubmissionError, ValidationError};
        if let Some(refusal) = self.total_epoch_error() {
            return Some(refusal.into());
        }
        if let Some(refusal) = crate::checked::AccountingRefusal::from_store(self) {
            return Some(refusal.validation_error().into());
        }
        Some(match self {
            Self::DuplicateSequence { tx_hash } => SubmissionError::TxAlreadySubmitted {
                hash: stellar_agent_core::hex::encode(tx_hash),
            }
            .into(),
            Self::BusinessIdConflict => ValidationError::OperationBusinessIdConflict.into(),
            Self::BusinessIdMismatch => ValidationError::OperationBusinessIdMismatch.into(),
            Self::OperationCapacity { detail } => SubmissionError::OperationCapacity {
                detail: detail.label(),
            }
            .into(),
            Self::AttemptOpen => SubmissionError::OperationAttemptOpen.into(),
            Self::AttemptLimit => SubmissionError::OperationAttemptLimit.into(),
            Self::RetryRefused => SubmissionError::RecoveryRetryRefused.into(),
            Self::OperationsOpen { open } => {
                ValidationError::ResetOperationsOpen { open: *open }.into()
            }
            Self::ApprovalsPending { pending } => {
                ValidationError::ResetApprovalsPending { pending: *pending }.into()
            }
            Self::PolicyDenied { reason }
                if matches!(
                    reason.as_ref(),
                    stellar_agent_core::policy::DenyReason::AccountUnread
                        | stellar_agent_core::policy::DenyReason::AccountCoveragePending
                        | stellar_agent_core::policy::DenyReason::AccountStale { .. }
                        | stellar_agent_core::policy::DenyReason::AccountFloorRefused { .. }
                ) =>
            {
                stellar_agent_core::error::WalletError::PolicyDenied {
                    reason: reason.clone(),
                }
            }
            Self::AuditAppendFailed { detail } => ValidationError::AuditAppendFailed {
                detail: detail.clone(),
            }
            .into(),
            Self::UnexpectedState { detail } => InternalError::UnexpectedState {
                detail: detail.clone(),
            }
            .into(),
            _ => return None,
        })
    }

    /// The business code for a state read or submission reservation refusal.
    #[must_use]
    pub fn submission_code(&self) -> &'static str {
        if let Some(error) = self.chain_validation_error() {
            return error.code();
        }
        self.operation_error()
            .map_or("submission.record_unavailable", |error| error.code())
    }

    /// Ends `refusal` with the no-recovery sentence when the store failed its
    /// integrity check. A backend failure can clear, and the other unverifiable
    /// states carry the sentence in their own text.
    #[must_use]
    pub fn with_recovery_notice(&self, refusal: String) -> String {
        if matches!(self, Self::HmacMismatch | Self::Invalid { .. }) {
            format!("{refusal}. {NO_RECOVERY_NOTICE}")
        } else {
            refusal
        }
    }
}

#[cfg(test)]
pub(super) mod reset_test {
    use super::store::{OwnerResetSignature, ResetConsent, ResetRecord};

    /// The owner public key for the fixture seed.
    pub(super) fn owner_of(seed: u8) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes()
    }

    /// Signs the exact reset statement with the fixture seed.
    pub(super) fn signed_by(seed: u8, row: &ResetRecord<'_>) -> ResetConsent {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        ResetConsent {
            owner_signature: Some(OwnerResetSignature {
                owner: owner_of(seed),
                signature: stellar_agent_core::policy::v1::signature::sign(
                    &row.statement_digest(),
                    &key,
                ),
            }),
        }
    }
}

#[cfg(test)]
mod display_tests {
    use super::WindowStoreError;

    #[test]
    fn signed_intent_live_explanation_has_only_its_required_space() {
        let base = "the spending window holds signed intents (authorization exposed, submission unknown: 1; bound: 2); the reset refuses while any stands.";
        for (explanation, expected) in [
            ("", base.to_owned()),
            ("Retained intent.", format!("{base} Retained intent.")),
        ] {
            let error = WindowStoreError::SignedIntentLive {
                explanation: explanation.into(),
                exposed: 1,
                bound: 2,
            };
            assert_eq!(error.to_string(), expected);
        }
    }
}
